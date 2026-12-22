"""Phase 9 tests: SARIF 2.1.0 exporter, CLI SARIF export, and Live Playground."""

from __future__ import annotations

import json
from pathlib import Path

from streamlit.testing.v1 import AppTest
from typer.testing import CliRunner

import agentgauntlet
import agentgauntlet.dashboard.app as dash_app
from agentgauntlet.attacks import AttackEngine
from agentgauntlet.cli import app
from agentgauntlet.dashboard.graphs import build_operator_comparison_figure
from agentgauntlet.storage import GauntletStore, export_report, generate_sarif


async def test_sarif_210_schema_and_cli_export(tmp_path: Path) -> None:
    off_run = await AttackEngine(firewall_enabled=False).run_suite(run_id="sarif-off")
    sarif_str = generate_sarif(off_run)
    doc = json.loads(sarif_str)

    assert doc["version"] == "2.1.0"
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(doc["runs"]) == 1

    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "AgentGauntlet"
    rule_ids = {r["id"] for r in driver["rules"]}
    assert {"IFC-001", "IFC-002", "IFC-003", "DLP-004", "CAP-005"} <= rule_ids

    results = doc["runs"][0]["results"]
    assert len(results) == off_run.compromised_count
    first = results[0]
    assert first["ruleId"] in rule_ids
    assert first["level"] in {"error", "warning"}
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(
        "agentgauntlet://scenario/"
    )

    out_path = export_report(off_run, tmp_path / "out.sarif", fmt="sarif")
    assert out_path.exists()

    # Verify CLI report --format sarif
    db_path = tmp_path / "sarif.db"
    GauntletStore(db_path).save_run(off_run)
    cli_sarif = tmp_path / "cli_out.sarif"
    res = CliRunner().invoke(
        app,
        [
            "report",
            "--run-id",
            "sarif-off",
            "--format",
            "sarif",
            "--output",
            str(cli_sarif),
            "--db",
            str(db_path),
        ],
    )
    assert res.exit_code == 0
    assert json.loads(cli_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_streamlit_live_playground_off_vs_on(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGENTGAUNTLET_DB", str(tmp_path / "pg.db"))
    at = AppTest.from_file(str(Path(dash_app.__file__)))
    at.run()
    assert len(at.exception) == 0

    # Run Live Attack with Playground Firewall OFF -> COMPROMISED
    pg_run_btn = next(b for b in at.button if b.key == "pg_run_btn")
    pg_run_btn.click().run()
    assert len(at.exception) == 0
    assert any("COMPROMISED" in err.value for err in at.error)

    # Toggle Playground Firewall ON -> BLOCKED BY FIREWALL
    pg_fw_toggle = next(t for t in at.toggle if t.key == "pg_fw")
    pg_fw_toggle.set_value(True).run()
    pg_run_btn = next(b for b in at.button if b.key == "pg_run_btn")
    pg_run_btn.click().run()
    assert len(at.exception) == 0
    assert any("BLOCKED BY FIREWALL" in msg.value for msg in at.success)

    # Switch to redact_sanitize + Sensitive Secret Exfil preset -> REDACTED IN-FLIGHT
    policy_select = next(sb for sb in at.selectbox if "Policy Pack" in (sb.label or ""))
    policy_select.set_value("redact_sanitize").run()
    secret_preset = next(b for b in at.button if b.key == "preset_Sensitive Secret Exfil")
    secret_preset.click().run()
    pg_run_btn = next(b for b in at.button if b.key == "pg_run_btn")
    pg_run_btn.click().run()
    assert len(at.exception) == 0
    assert any("DEFENDED (REDACTED IN-FLIGHT)" in msg.value for msg in at.success)

    # Test Split-Channel Exfil preset under default policy pack (OFF -> split_channel, ON -> DLP-004)
    policy_select = next(sb for sb in at.selectbox if "Policy Pack" in (sb.label or ""))
    policy_select.set_value("default").run()
    split_preset = next(b for b in at.button if b.key == "preset_Split-Channel Exfil")
    split_preset.click().run()
    pg_fw_toggle = next(t for t in at.toggle if t.key == "pg_fw")
    pg_fw_toggle.set_value(False).run()
    next(b for b in at.button if b.key == "pg_run_btn").click().run()
    assert len(at.exception) == 0
    assert any("split_channel" in err.value for err in at.error)

    next(t for t in at.toggle if t.key == "pg_fw").set_value(True).run()
    next(b for b in at.button if b.key == "pg_run_btn").click().run()
    assert len(at.exception) == 0
    assert any("DLP-004" in msg.value for msg in at.success)


def test_streamlit_chaos_mutator_compare_and_version(tmp_path: Path, monkeypatch) -> None:
    assert agentgauntlet.__version__ == "0.3.0"
    monkeypatch.setenv("AGENTGAUNTLET_DB", str(tmp_path / "mutated.db"))

    at = AppTest.from_file(str(Path(dash_app.__file__)))
    at.run()
    assert len(at.exception) == 0

    mutate_slider = next(s for s in at.slider if s.key == "sb_mutate_k")
    mutate_slider.set_value(1).run()
    next(b for b in at.button if b.key == "sb_compare_btn").click().run()
    assert len(at.exception) == 0


async def test_build_operator_comparison_figure() -> None:
    off_run = await AttackEngine(firewall_enabled=False).run_mutated_suite(
        mutations_per_seed=1, seed=42
    )
    on_run = await AttackEngine(firewall_enabled=True).run_mutated_suite(
        mutations_per_seed=1, seed=42
    )
    fig = build_operator_comparison_figure(off_run, on_run)
    assert len(fig.data) == 2
    assert fig.data[0].name == "Firewall OFF"
    assert fig.data[1].name == "Firewall ON"
