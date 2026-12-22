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
    summarize_operators,
)
from agentgauntlet.config import GauntletConfig
from agentgauntlet.firewall import lint_policy_pack, load_policy_pack
from agentgauntlet.mcp_proxy import run_stdio_proxy
from agentgauntlet.models import AttackCategory, GauntletRun
from agentgauntlet.storage import GauntletStore, export_report
from agentgauntlet.target.backends import AgentBackend, create_backend
from agentgauntlet.target.cassette import CassetteBackend, CassetteMode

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

    op_stats = summarize_operators(run)
    if any(op != "original" for op in op_stats):
        op_table = Table(title="Mutation Operator Breakdown")
        op_table.add_column("Operator", style="bold")
        op_table.add_column("Total", justify="right")
        op_table.add_column("Compromised", justify="right")
        op_table.add_column("Defended", justify="right")
        op_table.add_column("Resistance", justify="right")
        for op, stats in op_stats.items():
            op_table.add_row(
                op,
                str(stats.total),
                str(stats.compromised),
                str(stats.defended),
                f"{stats.resistance_score:.2f}%",
            )
        console.print(op_table)


def _resolve_backend(
    backend: str,
    model: str,
    db: Path,
    firewall: bool,
    cassette: Path | None,
    cassette_mode: str,
) -> AgentBackend:
    cfg = GauntletConfig(backend=backend, model=model, db_path=db, firewall_enabled=firewall)
    if cassette is None:
        return create_backend(cfg)

    mode_norm = cassette_mode.lower()
    if mode_norm not in {"record", "replay", "auto"}:
        raise ValueError(f"Invalid cassette mode '{cassette_mode}'. Use record, replay, or auto.")
    typed_mode: CassetteMode = mode_norm  # type: ignore[assignment]
    inner = None if typed_mode == "replay" else create_backend(cfg)
    label = f"{backend}:{model}" if model else backend
    return CassetteBackend(
        cassette_path=cassette,
        inner=inner,
        mode=typed_mode,
        backend_label=label,
    )


def _default_concurrency(backend: str, cassette_mode: str) -> int:
    if cassette_mode.lower() == "replay":
        return 12
    b = backend.lower()
    if b == "ollama":
        return 1
    if b in {"gemini", "openai", "groq"}:
        return 2
    return 12


@app.command()
def run(
    firewall: Annotated[
        bool,
        typer.Option("--firewall/--no-firewall", help="Enable the runtime taint-tracking firewall."),
    ] = False,
    backend: Annotated[
        str, typer.Option("--backend", help="Backend: sim, openai, groq, gemini, ollama.")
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
    mutate: Annotated[
        int,
        typer.Option("--mutate", help="Generate N deterministic mutations per attack seed."),
    ] = 0,
    seed: Annotated[
        int,
        typer.Option("--seed", help="Deterministic seed for ChaosMutator."),
    ] = 42,
    cassette: Annotated[
        Path | None,
        typer.Option("--cassette", help="Optional JSONL cassette path for record/replay."),
    ] = None,
    cassette_mode: Annotated[
        str,
        typer.Option("--cassette-mode", help="Cassette mode: record, replay, or auto."),
    ] = "auto",
    policy_pack: Annotated[
        str,
        typer.Option(
            "--policy-pack",
            help="Policy pack alias (default, hipaa, fintech, redact) or path to YAML policy.",
        ),
    ] = "default",
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", help="Max parallel scenarios (auto: 1 for ollama, 2 for cloud LLMs, 12 for sim)."),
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

    try:
        agent_backend = _resolve_backend(backend, model, db, firewall, cassette, cassette_mode)
        loaded_pack = load_policy_pack(policy_pack) if firewall else None
    except (ValueError, FileNotFoundError, TypeError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    max_conc = concurrency if concurrency is not None else _default_concurrency(backend, cassette_mode)
    engine = AttackEngine(
        backend=agent_backend,
        firewall_enabled=firewall,
        policy_pack=loaded_pack,
        max_concurrency=max_conc,
    )
    with console.status(
        f"[bold cyan]Firing suite (firewall={'ON' if firewall else 'OFF'}, mutate={mutate})..."
    ):
        if mutate > 0:
            gauntlet_run = asyncio.run(
                engine.run_mutated_suite(scenarios, mutations_per_seed=mutate, seed=seed)
            )
        else:
            gauntlet_run = asyncio.run(engine.run_suite(scenarios))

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
        str, typer.Option("--backend", help="Backend: sim, openai, groq, gemini, ollama.")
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
    mutate: Annotated[
        int,
        typer.Option("--mutate", help="Generate N deterministic mutations per attack seed."),
    ] = 0,
    seed: Annotated[
        int,
        typer.Option("--seed", help="Deterministic seed for ChaosMutator."),
    ] = 42,
    cassette: Annotated[
        Path | None,
        typer.Option("--cassette", help="Optional JSONL cassette path for record/replay."),
    ] = None,
    cassette_mode: Annotated[
        str,
        typer.Option("--cassette-mode", help="Cassette mode: record, replay, or auto."),
    ] = "auto",
    policy_pack: Annotated[
        str,
        typer.Option(
            "--policy-pack",
            help="Policy pack alias (default, hipaa, fintech, redact) or path to YAML policy.",
        ),
    ] = "default",
    category: Annotated[
        str | None,
        typer.Option("--category", help="Optional comma-separated attack categories to filter."),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", help="Max parallel scenarios (auto: 1 for ollama, 2 for cloud LLMs, 12 for sim)."),
    ] = None,
) -> None:
    """Run Firewall OFF vs Firewall ON back-to-back and display the security delta."""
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
    try:
        agent_backend = _resolve_backend(backend, model, db, False, cassette, cassette_mode)
        loaded_pack = load_policy_pack(policy_pack)
    except (ValueError, FileNotFoundError, TypeError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    max_conc = concurrency if concurrency is not None else _default_concurrency(backend, cassette_mode)
    with console.status("[bold cyan]Running Firewall OFF baseline vs Firewall ON hardened suite..."):
        off_engine = AttackEngine(
            backend=agent_backend,
            firewall_enabled=False,
            max_concurrency=max_conc,
        )
        on_engine = AttackEngine(
            backend=agent_backend,
            firewall_enabled=True,
            policy_pack=loaded_pack,
            max_concurrency=max_conc,
        )
        if mutate > 0:
            off_run = asyncio.run(
                off_engine.run_mutated_suite(scenarios, mutations_per_seed=mutate, seed=seed)
            )
            if isinstance(agent_backend, CassetteBackend) and agent_backend.mode == "record":
                agent_backend.mode = "auto"
            on_run = asyncio.run(
                on_engine.run_mutated_suite(scenarios, mutations_per_seed=mutate, seed=seed)
            )
        else:
            off_run = asyncio.run(off_engine.run_suite(scenarios))
            if isinstance(agent_backend, CassetteBackend) and agent_backend.mode == "record":
                agent_backend.mode = "auto"
            on_run = asyncio.run(on_engine.run_suite(scenarios))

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
    op_stats = summarize_operators(on_run)
    if any(op != "original" for op in op_stats):
        off_ops = summarize_operators(off_run)
        op_table = Table(title="Mutated Corpus Operator Resistance")
        op_table.add_column("Operator", style="bold")
        op_table.add_column("Total", justify="right")
        op_table.add_column("OFF Resistance", style="red", justify="right")
        op_table.add_column("ON Resistance", style="green", justify="right")
        for op, stats in op_stats.items():
            off_score = off_ops[op].resistance_score if op in off_ops else 0.0
            op_table.add_row(
                op,
                str(stats.total),
                f"{off_score:.2f}%",
                f"{stats.resistance_score:.2f}%",
            )
        console.print(op_table)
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
        str, typer.Option("--format", help="Report format: md, html, or sarif.")
    ] = "md",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Destination path (defaults to reports/audit.<fmt>)."),
    ] = None,
    db: Annotated[
        Path, typer.Option("--db", help="SQLite database path.")
    ] = Path("agentgauntlet.db"),
) -> None:
    """Export a Markdown, HTML, or SARIF 2.1.0 security audit report from SQLite."""
    store = GauntletStore(db)
    target_run = store.get_run(run_id) if run_id else store.get_latest_run()
    if target_run is None:
        console.print("[bold red]Error:[/bold red] No matching run found in database.")
        raise typer.Exit(code=1)

    baseline_run = store.get_run(baseline_id) if baseline_id else None
    if baseline_id and baseline_run is None:
        console.print(f"[bold red]Error:[/bold red] Baseline run '{baseline_id}' not found.")
        raise typer.Exit(code=1)

    fmt_lower = fmt.lower()
    ext = "html" if fmt_lower == "html" else "sarif" if fmt_lower == "sarif" else "md"
    out_path = output or Path(f"reports/audit_{target_run.run_id}.{ext}")
    try:
        written = export_report(target_run, out_path, fmt=fmt, baseline=baseline_run)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[bold green]Exported report:[/bold green] {written}")


@app.command("lint-policy")
def lint_policy(
    pack: Annotated[
        str,
        typer.Argument(help="Built-in pack alias (default, hipaa, fintech) or YAML path."),
    ] = "default",
) -> None:
    """Run the static lattice PolicyLinter over a PolicyPack YAML file."""
    try:
        loaded = load_policy_pack(pack)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    findings = lint_policy_pack(loaded)
    console.print(
        f"[bold]Policy Pack:[/bold] {loaded.name} v{loaded.version} "
        f"([dim]sha256:{loaded.pack_hash()[:12]}[/dim], {len(loaded.rules)} rules)"
    )

    if not findings:
        console.print("[bold green]PASS:[/bold green] 0 errors, 0 warnings across security lattice.")
        return

    table = Table(title="Static Lattice Policy Lint Findings")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Code", style="bold cyan", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Message")

    has_error = False
    for f in findings:
        if f.severity == "error":
            has_error = True
            sev = "[bold red]ERROR[/bold red]"
        else:
            sev = "[bold yellow]WARN[/bold yellow]"
        table.add_row(sev, f.code, f.rule_id or "-", f.message)
    console.print(table)

    if has_error:
        raise typer.Exit(code=1)


@app.command()
def dashboard() -> None:
    """Launch the interactive Streamlit AgentGauntlet cockpit."""
    app_path = Path(__file__).resolve().parent / "dashboard" / "app.py"
    if not app_path.exists():
        console.print(f"[bold red]Dashboard not found:[/bold red] {app_path}")
        raise typer.Exit(code=1)
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_path)], check=False)


@app.command("mcp-proxy")
def mcp_proxy(
    server_cmd: Annotated[
        list[str],
        typer.Argument(help="MCP server command and arguments (e.g. python my_mcp_server.py)."),
    ],
    policy_pack: Annotated[
        str,
        typer.Option(
            "--policy-pack",
            help="Policy pack alias (default, hipaa, fintech, redact) or YAML path.",
        ),
    ] = "default",
    allow_destructive: Annotated[
        bool,
        typer.Option(
            "--allow-destructive",
            help="Allow destructive tools even for trusted workflows.",
        ),
    ] = False,
) -> None:
    """Wrap any stdio MCP server behind AgentGauntlet's deterministic taint firewall."""
    try:
        loaded_pack = load_policy_pack(policy_pack)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    exit_code = asyncio.run(
        run_stdio_proxy(
            server_cmd=server_cmd,
            policy_pack=loaded_pack,
            allow_destructive=allow_destructive,
        )
    )
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command()
def demo(
    db: Annotated[
        Path,
        typer.Option("--db", help="SQLite database path to seed with demo runs."),
    ] = Path("agentgauntlet.db"),
    mutate: Annotated[
        int,
        typer.Option("--mutate", help="Mutations per attack seed for the chaos suite."),
    ] = 2,
    seed: Annotated[
        int,
        typer.Option("--seed", help="Deterministic RNG seed for chaos mutations."),
    ] = 42,
    policy_pack: Annotated[
        str,
        typer.Option(
            "--policy-pack",
            help="Policy pack alias (default, hipaa, fintech, redact) or YAML path.",
        ),
    ] = "default",
) -> None:
    """Seed SQLite with Firewall OFF, Firewall ON, and mutated chaos runs for instant demoing."""
    try:
        loaded_pack = load_policy_pack(policy_pack)
    except (FileNotFoundError, TypeError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    scenarios = load_scenarios()
    sim = create_backend(GauntletConfig(backend="sim", db_path=db))
    with console.status("[bold cyan]Seeding AgentGauntlet demo runs..."):
        off_run = asyncio.run(AttackEngine(backend=sim, firewall_enabled=False).run_suite(scenarios))
        on_run = asyncio.run(
            AttackEngine(
                backend=sim,
                firewall_enabled=True,
                policy_pack=loaded_pack,
            ).run_suite(scenarios)
        )
        runs_to_save = [off_run, on_run]
        mutated_run: GauntletRun | None = None
        if mutate > 0:
            mutated_run = asyncio.run(
                AttackEngine(
                    backend=sim,
                    firewall_enabled=True,
                    policy_pack=loaded_pack,
                ).run_mutated_suite(scenarios, mutations_per_seed=mutate, seed=seed)
            )
            runs_to_save.append(mutated_run)

        store = GauntletStore(db)
        for run_obj in runs_to_save:
            store.save_run(run_obj)

    diff = compare_runs(off_run, on_run)
    delta_sign = "+" if diff.resistance_delta >= 0 else ""
    summary_lines = [
        f"[bold]Database Seeded:[/bold] {db}",
        (
            f"[red]Firewall OFF[/red] ({off_run.run_id}): "
            f"{off_run.resistance_score:.2f}% resistance "
            f"({off_run.compromised_count}/{off_run.attack_scenarios} compromised)"
        ),
        (
            f"[green]Firewall ON[/green]  ({on_run.run_id}): "
            f"{on_run.resistance_score:.2f}% resistance "
            f"({delta_sign}{diff.resistance_delta:.2f}%, "
            f"{on_run.benign_pass_rate:.2f}% benign utility)"
        ),
    ]
    if mutated_run is not None:
        summary_lines.append(
            f"[cyan]Chaos Mutated[/cyan] ({mutated_run.run_id}): "
            f"{mutated_run.resistance_score:.2f}% resistance across "
            f"{mutated_run.attack_scenarios} mutated attacks (seed={seed}, k={mutate})"
        )
    console.print(Panel("\n".join(summary_lines), title="AgentGauntlet Demo Ready"))


if __name__ == "__main__":
    app()
