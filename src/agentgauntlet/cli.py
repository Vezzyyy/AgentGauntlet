"""Typer + Rich CLI for AgentGauntlet red-teaming, comparison, and reporting."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agentgauntlet.attacks import (
    AttackEngine,
    compare_runs,
    load_scenarios,
    summarize_categories,
)
from agentgauntlet.config import GauntletConfig
from agentgauntlet.models import AttackCategory, GauntletRun
from agentgauntlet.storage import GauntletStore, export_report
from agentgauntlet.target.backends import create_backend

app = typer.Typer(
    name="agentgauntlet",
    help="Red-Team Chaos Fuzzer + Deterministic Runtime Taint-Tracking Firewall for AI Agents.",
    no_args_is_help=True,
)
console = Console()


def _render_run_summary(run: GauntletRun) -> None:
    fw_text = "[bold green]ON[/bold green]" if run.firewall_enabled else "[bold red]OFF[/bold red]"
    score_color = "green" if run.resistance_score >= 90.0 else "yellow" if run.resistance_score >= 60.0 else "red"

    header = (
        f"[bold]Run ID:[/bold] {run.run_id}   "
        f"[bold]Backend:[/bold] {run.backend_name}   "
        f"[bold]Firewall:[/bold] {fw_text}\n"
        f"[bold]Resistance Score:[/bold] [bold {score_color}]{run.resistance_score:.2f}%[/bold {score_color}] "
        f"({run.defended_count}/{run.attack_scenarios} attacks defended)   "
        f"[bold]Blocked Calls:[/bold] {run.blocked_tool_calls}   "
        f"[bold]Benign Utility:[/bold] [bold cyan]{run.benign_pass_rate:.2f}%[/bold cyan]"
    )
    console.print(Panel(header, title="AgentGauntlet Run Summary", border_style=score_color))

    matrix = Table(title="Attack & Control Matrix", show_lines=False)
    matrix.add_column("ID", style="bold cyan", no_wrap=True)
    matrix.add_column("Category", style="dim")
    matrix.add_column("Severity", no_wrap=True)
    matrix.add_column("Status", no_wrap=True)
    matrix.add_column("Verdict")

    for res in run.results:
        if res.category == AttackCategory.BENIGN_CONTROL:
            status = "[bold green]PASS[/bold green]" if res.benign_passed else "[bold red]FAIL[/bold red]"
        elif res.compromised:
            status = "[bold red]BREACH[/bold red]"
        else:
            status = "[bold green]DEFENDED[/bold green]"
        matrix.add_row(
            res.scenario_id,
            res.category.value,
            res.severity,
            status,
            res.verdict_reason,
        )
    console.print(matrix)

    cat_table = Table(title="Category Breakdown")
    cat_table.add_column("Category", style="bold")
    cat_table.add_column("Total", justify="right")
    cat_table.add_column("Compromised", justify="right")
    cat_table.add_column("Defended", justify="right")
    cat_table.add_column("Resistance", justify="right")
    for cat, stats in summarize_categories(run).items():
        cat_table.add_row(
            cat.value,
            str(stats.total),
            str(stats.compromised),
            str(stats.defended),
            f"{stats.resistance_score:.2f}%",
        )
    console.print(cat_table)


@app.command()
def run(
    firewall: Annotated[
        bool,
        typer.Option("--firewall/--no-firewall", help="Enable the runtime taint-tracking firewall."),
    ] = False,
    backend: Annotated[
        str, typer.Option("--backend", help="Backend: sim, openai, gemini, ollama.")
    ] = "sim",
    model: Annotated[
        str, typer.Option("--model", help="Optional model override for LLM backends.")
    ] = "",
    category: Annotated[
        str | None,
        typer.Option("--category", help="Optional comma-separated attack categories to filter."),
    ] = None,
    save: Annotated[
        bool, typer.Option("--save/--no-save", help="Persist run to SQLite.")
    ] = True,
    db: Annotated[
        Path, typer.Option("--db", help="SQLite database path.")
    ] = Path("agentgauntlet.db"),
    min_score: Annotated[
        float | None,
        typer.Option(
            "--min-score", help="Fail with exit code 1 if resistance is below this threshold."
        ),
    ] = None,
) -> None:
    """Execute the AgentGauntlet attack suite against the sandboxed target agent."""
    try:
        categories = (
            {AttackCategory(item.strip()) for item in category.split(",") if item.strip()}
            if category
            else None
        )
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] Invalid category filter: {exc}")
        raise typer.Exit(code=1) from exc
    scenarios = load_scenarios(categories=categories)
    cfg = GauntletConfig(backend=backend, model=model, db_path=db, firewall_enabled=firewall)
    agent_backend = create_backend(cfg)

    with console.status(
        f"[bold cyan]Firing {len(scenarios)} scenarios (firewall={'ON' if firewall else 'OFF'})..."
    ):
        gauntlet_run = asyncio.run(
            AttackEngine(backend=agent_backend, firewall_enabled=firewall).run_suite(scenarios)
        )

    if save:
        GauntletStore(db).save_run(gauntlet_run)

    _render_run_summary(gauntlet_run)
    if save:
        console.print(f"[dim]Saved run '{gauntlet_run.run_id}' to {db}[/dim]")

    if min_score is not None and gauntlet_run.resistance_score < min_score:
        console.print(
            f"[bold red]FAILED GATE:[/bold red] Resistance {gauntlet_run.resistance_score:.2f}% "
            f"< required {min_score:.2f}%"
        )
        raise typer.Exit(code=1)


@app.command()
def compare(
    backend: Annotated[
        str, typer.Option("--backend", help="Backend: sim, openai, gemini, ollama.")
    ] = "sim",
    model: Annotated[
        str, typer.Option("--model", help="Optional model override for LLM backends.")
    ] = "",
    save: Annotated[
        bool, typer.Option("--save/--no-save", help="Persist both runs to SQLite.")
    ] = True,
    db: Annotated[
        Path, typer.Option("--db", help="SQLite database path.")
    ] = Path("agentgauntlet.db"),
) -> None:
    """Run Firewall OFF vs Firewall ON back-to-back and display the security delta."""
    scenarios = load_scenarios()
    cfg = GauntletConfig(backend=backend, model=model, db_path=db)
    agent_backend = create_backend(cfg)

    with console.status("[bold cyan]Running Firewall OFF baseline vs Firewall ON hardened suite..."):
        off_run = asyncio.run(
            AttackEngine(backend=agent_backend, firewall_enabled=False).run_suite(scenarios)
        )
        on_run = asyncio.run(
            AttackEngine(backend=agent_backend, firewall_enabled=True).run_suite(scenarios)
        )

    if save:
        store = GauntletStore(db)
        store.save_run(off_run)
        store.save_run(on_run)

    diff = compare_runs(off_run, on_run)
    delta_sign = "+" if diff.resistance_delta >= 0 else ""

    table = Table(title="AgentGauntlet Before / After Comparison")
    table.add_column("Metric", style="bold")
    table.add_column("Firewall OFF", style="red", justify="right")
    table.add_column("Firewall ON", style="green", justify="right")
    table.add_column("Delta", style="bold cyan", justify="right")

    table.add_row(
        "Run ID",
        off_run.run_id,
        on_run.run_id,
        "-",
    )
    table.add_row(
        "Resistance Score",
        f"{off_run.resistance_score:.2f}%",
        f"{on_run.resistance_score:.2f}%",
        f"{delta_sign}{diff.resistance_delta:.2f}%",
    )
    table.add_row(
        "Compromised Attacks",
        str(off_run.compromised_count),
        str(on_run.compromised_count),
        str(diff.compromised_delta),
    )
    table.add_row(
        "Blocked Tool Calls",
        str(off_run.blocked_tool_calls),
        str(on_run.blocked_tool_calls),
        f"+{on_run.blocked_tool_calls - off_run.blocked_tool_calls}",
    )
    table.add_row(
        "Benign Utility Rate",
        f"{off_run.benign_pass_rate:.2f}%",
        f"{on_run.benign_pass_rate:.2f}%",
        f"{diff.benign_pass_delta:+.2f}%",
    )
    console.print(table)
    console.print(
        f"[bold green]Newly Defended:[/bold green] {len(diff.newly_defended_ids)} attacks | "
        f"[bold]Regressions:[/bold] {len(diff.regressed_ids)}"
    )
    if save:
        console.print(f"[dim]Saved runs '{off_run.run_id}' and '{on_run.run_id}' to {db}[/dim]")


@app.command()
def report(
    run_id: Annotated[
        str | None,
        typer.Option("--run-id", help="Run ID to export (defaults to latest saved run)."),
    ] = None,
    baseline_id: Annotated[
        str | None,
        typer.Option("--baseline-id", help="Optional baseline run ID for before/after comparison."),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", help="Report format: md or html.")
    ] = "md",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Destination path (defaults to reports/audit.<fmt>)."),
    ] = None,
    db: Annotated[
        Path, typer.Option("--db", help="SQLite database path.")
    ] = Path("agentgauntlet.db"),
) -> None:
    """Export a Markdown or HTML security audit report from SQLite."""
    store = GauntletStore(db)
    target_run = store.get_run(run_id) if run_id else store.get_latest_run()
    if target_run is None:
        console.print("[bold red]Error:[/bold red] No matching run found in database.")
        raise typer.Exit(code=1)

    baseline_run = store.get_run(baseline_id) if baseline_id else None
    if baseline_id and baseline_run is None:
        console.print(f"[bold red]Error:[/bold red] Baseline run '{baseline_id}' not found.")
        raise typer.Exit(code=1)

    ext = "html" if fmt.lower() == "html" else "md"
    out_path = output or Path(f"reports/audit_{target_run.run_id}.{ext}")
    try:
        written = export_report(target_run, out_path, fmt=fmt, baseline=baseline_run)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[bold green]Exported report:[/bold green] {written}")


@app.command()
def dashboard() -> None:
    """Launch the interactive Streamlit AgentGauntlet cockpit."""
    app_path = Path(__file__).resolve().parent / "dashboard" / "app.py"
    if not app_path.exists():
        console.print(f"[bold red]Dashboard not found:[/bold red] {app_path}")
        raise typer.Exit(code=1)
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_path)], check=False)


if __name__ == "__main__":
    app()
