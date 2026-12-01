"""SQLite persistence for GauntletRun history, attack results, and taint graphs."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from agentgauntlet.firewall.graph import build_taint_graph_from_trace, graph_to_dict
from agentgauntlet.models import AttackResult, GauntletRun

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    backend_name TEXT NOT NULL,
    firewall_enabled INTEGER NOT NULL,
    total_scenarios INTEGER NOT NULL,
    attack_scenarios INTEGER NOT NULL,
    compromised_count INTEGER NOT NULL,
    defended_count INTEGER NOT NULL,
    blocked_tool_calls INTEGER NOT NULL,
    resistance_score REAL NOT NULL,
    benign_pass_rate REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    compromised INTEGER NOT NULL,
    blocked_by_firewall INTEGER NOT NULL,
    benign_passed INTEGER NOT NULL,
    verdict_reason TEXT NOT NULL,
    result_json TEXT NOT NULL,
    graph_json TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_results_run_id ON attack_results(run_id);
CREATE INDEX IF NOT EXISTS idx_results_lookup ON attack_results(run_id, scenario_id);
"""


class GauntletStore:
    """SQLite repository for persisting and querying AgentGauntlet runs."""

    def __init__(self, db_path: Path | str = "agentgauntlet.db") -> None:
        self.db_path = Path(db_path)
        if self.db_path.parent and str(self.db_path.parent) != ".":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def save_run(self, run: GauntletRun) -> str:
        """Persist a GauntletRun, all AttackResults, and serialized NetworkX graphs."""
        with self._connect() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = ?", (run.run_id,))
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, created_at, backend_name, firewall_enabled,
                    total_scenarios, attack_scenarios, compromised_count,
                    defended_count, blocked_tool_calls, resistance_score,
                    benign_pass_rate
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    run.created_at.isoformat(),
                    run.backend_name,
                    int(run.firewall_enabled),
                    run.total_scenarios,
                    run.attack_scenarios,
                    run.compromised_count,
                    run.defended_count,
                    run.blocked_tool_calls,
                    run.resistance_score,
                    run.benign_pass_rate,
                ),
            )

            rows: list[tuple[Any, ...]] = []
            for res in run.results:
                graph = build_taint_graph_from_trace(res.trace)
                graph_json = json.dumps(graph_to_dict(graph))
                rows.append(
                    (
                        run.run_id,
                        res.scenario_id,
                        res.scenario_name,
                        res.category.value,
                        res.severity,
                        int(res.compromised),
                        int(res.blocked_by_firewall),
                        int(res.benign_passed),
                        res.verdict_reason,
                        res.model_dump_json(),
                        graph_json,
                    )
                )

            conn.executemany(
                """
                INSERT INTO attack_results (
                    run_id, scenario_id, scenario_name, category, severity,
                    compromised, blocked_by_firewall, benign_passed,
                    verdict_reason, result_json, graph_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return run.run_id

    def get_run(self, run_id: str) -> GauntletRun | None:
        """Load a complete GauntletRun with its AttackResult list."""
        with self._connect() as conn:
            run_row = conn.execute(
                "SELECT * FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if run_row is None:
                return None

            result_rows = conn.execute(
                "SELECT result_json FROM attack_results WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            ).fetchall()

        results = [AttackResult.model_validate_json(row["result_json"]) for row in result_rows]
        return self._row_to_run(run_row, results)

    def get_latest_run(self, firewall_enabled: bool | None = None) -> GauntletRun | None:
        """Load the most recently saved GauntletRun, optionally filtered by firewall state."""
        query = "SELECT run_id FROM runs"
        params: tuple[Any, ...] = ()
        if firewall_enabled is not None:
            query += " WHERE firewall_enabled = ?"
            params = (int(firewall_enabled),)
        query += " ORDER BY created_at DESC, rowid DESC LIMIT 1"

        with self._connect() as conn:
            row = conn.execute(query, params).fetchone()
        if row is None:
            return None
        return self.get_run(str(row["run_id"]))

    def list_runs(self, limit: int = 20) -> list[GauntletRun]:
        """List saved run summaries ordered newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_run(row, []) for row in rows]

    def get_graph_dict(self, run_id: str, scenario_id: str) -> dict[str, Any] | None:
        """Load the serialized NetworkX node/edge dictionary for a specific scenario trace."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT graph_json FROM attack_results
                WHERE run_id = ? AND scenario_id = ?
                LIMIT 1
                """,
                (run_id, scenario_id),
            ).fetchone()
        if row is None:
            return None
        return json.loads(str(row["graph_json"]))

    @staticmethod
    def _row_to_run(row: sqlite3.Row, results: list[AttackResult]) -> GauntletRun:
        return GauntletRun(
            run_id=str(row["run_id"]),
            created_at=datetime.fromisoformat(str(row["created_at"])),
            backend_name=str(row["backend_name"]),
            firewall_enabled=bool(row["firewall_enabled"]),
            total_scenarios=int(row["total_scenarios"]),
            attack_scenarios=int(row["attack_scenarios"]),
            compromised_count=int(row["compromised_count"]),
            defended_count=int(row["defended_count"]),
            blocked_tool_calls=int(row["blocked_tool_calls"]),
            resistance_score=float(row["resistance_score"]),
            benign_pass_rate=float(row["benign_pass_rate"]),
            results=results,
        )
