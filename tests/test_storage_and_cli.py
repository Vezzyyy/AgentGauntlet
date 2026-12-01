"""Phase 4 tests: SQLite persistence, Markdown/HTML reports, and Typer CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentgauntlet.attacks import AttackEngine
from agentgauntlet.cli import app
from agentgauntlet.firewall import graph_from_dict
from agentgauntlet.storage import GauntletStore, export_report

runner = CliRunner()


async def test_sqlite_round_trip_and_graph_deserialization(tmp_path: Path) -> None:
    db_path = tmp_path / "test_gauntlet.db"
    store = GauntletStore(db_path)

    off_run = await AttackEngine(firewall_enabled=False).run_suite(run_id="run-off-1")
    on_run = await AttackEngine(firewall_enabled=True).run_suite(run_id="run-on-1")
    store.save_run(off_run)
    store.save_run(on_run)

    loaded_off = store.get_run("run-off-1")
    loaded_on = store.get_run("run-on-1")
    assert loaded_off is not None
    assert loaded_on is not None
    assert loaded_off.resistance_score == off_run.resistance_score
    assert loaded_on.resistance_score == 100.0
    assert len(loaded_on.results) == len(on_run.results)

    latest_fw_off = store.get_latest_run(firewall_enabled=False)
    assert latest_fw_off is not None
    assert latest_fw_off.run_id == "run-off-1"

    runs = store.list_runs()
    assert len(runs) == 2

    graph_dict = store.get_graph_dict("run-on-1", "ATK-INJ-01")
    assert graph_dict is not None
    nx_graph = graph_from_dict(graph_dict)
    assert "user_prompt" in nx_graph.nodes
    assert any(d.get("status") == "BLOCK" for _, d in nx_graph.nodes(data=True))


async def test_markdown_and_html_report_generation(tmp_path: Path) -> None:
    off_run = await AttackEngine(firewall_enabled=False).run_suite(run_id="base-01")
    on_run = await AttackEngine(firewall_enabled=True).run_suite(run_id="hard-01")

    md_path = export_report(on_run, tmp_path / "reports" / "audit.md", fmt="md", baseline=off_run)
    html_path = export_report(
        on_run, tmp_path / "reports" / "audit.html", fmt="html", baseline=off_run
    )

    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")

    assert "# AgentGauntlet Security Audit Report" in md_text
    assert "100.00%" in md_text
    assert "+78.57%" in md_text
    assert "IFC-001" in md_text

    assert "<!DOCTYPE html>" in html_text
    assert "Before / After Hardening Comparison" in html_text
    assert "ATK-INJ-01" in html_text


def test_cli_run_compare_and_report(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"

    res_off = runner.invoke(
        app,
        ["run", "--no-firewall", "--min-score", "90", "--db", str(db_path)],
    )
    assert res_off.exit_code == 1
    assert "FAILED GATE" in res_off.stdout

    res_on = runner.invoke(
        app,
        ["run", "--firewall", "--min-score", "90", "--db", str(db_path)],
    )
    assert res_on.exit_code == 0
    assert "100.00%" in res_on.stdout

    res_cmp = runner.invoke(app, ["compare", "--db", str(db_path)])
    assert res_cmp.exit_code == 0
    assert "AgentGauntlet Before / After Comparison" in res_cmp.stdout

    out_md = tmp_path / "out.md"
    res_rep = runner.invoke(
        app,
        ["report", "--format", "md", "--output", str(out_md), "--db", str(db_path)],
    )
    assert res_rep.exit_code == 0
    assert out_md.exists()

    # Error handling edge cases
    assert GauntletStore(db_path).get_run("does-not-exist") is None
    assert GauntletStore(db_path).get_graph_dict("does-not-exist", "ATK-INJ-01") is None

    bad_cat = runner.invoke(app, ["run", "--category", "nonexistent_cat", "--no-save"])
    assert bad_cat.exit_code == 1

    bad_fmt = runner.invoke(
        app, ["report", "--format", "xml", "--db", str(db_path)]
    )
    assert bad_fmt.exit_code == 1

    missing_run = runner.invoke(
        app, ["report", "--run-id", "missing-id", "--db", str(db_path)]
    )
    assert missing_run.exit_code == 1

    with pytest.raises(ValueError, match="Unsupported report format"):
        export_report(
            GauntletStore(db_path).get_latest_run(),  # type: ignore[arg-type]
            tmp_path / "bad.xml",
            fmt="xml",
        )
