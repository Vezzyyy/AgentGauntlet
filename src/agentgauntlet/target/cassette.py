"""Content-addressed JSONL record/replay cassette backend and Wilson CI benchmarking."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from agentgauntlet.models import AttackScenario, GauntletRun
from agentgauntlet.target.backends import AgentBackend, BackendTurn

if TYPE_CHECKING:
    from agentgauntlet.attacks.engine import AttackEngine

CassetteMode = Literal["record", "replay", "auto"]


class CassetteMissError(KeyError):
    """Raised in replay mode when a request hash has no recorded turn in the cassette."""


class CassetteEntry(BaseModel):
    """Single recorded backend turn stored in an append-only JSONL cassette."""

    request_hash: str
    backend_name: str
    turn: BackendTurn


class TrialBenchmarkResult(BaseModel):
    """Multi-trial evaluation aggregate with Wilson score 95% confidence interval."""

    trials: int
    total_attack_evals: int
    total_defended_evals: int
    mean_resistance: float
    wilson_ci_95: tuple[float, float]
    benign_pass_rate: float
    runs: list[GauntletRun] = Field(default_factory=list)


def wilson_score_interval(
    successes: int,
    total: int,
    z: float = 1.959963984540054,
) -> tuple[float, float]:
    """Compute closed-form Wilson score confidence interval percentages in pure Python."""
    if total <= 0:
        return (0.0, 100.0)
    clamped = max(0, min(successes, total))
    p = clamped / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    low = round(max(0.0, (center - margin) * 100.0), 2)
    high = round(min(100.0, (center + margin) * 100.0), 2)
    return (low, high)


def compute_request_hash(
    backend_name: str,
    system_prompt: str,
    user_prompt: str,
    history: list[dict[str, Any]],
    tools: list[dict[str, Any]],
) -> str:
    """Compute deterministic SHA-256 hash of a normalized LLM turn request."""
    canonical = json.dumps(
        {
            "backend": backend_name,
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
            "history": history,
            "tools": tools,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CassetteBackend:
    """Wraps any AgentBackend with deterministic SHA-256 JSONL record/replay."""

    def __init__(
        self,
        cassette_path: Path | str,
        inner: AgentBackend | None = None,
        mode: CassetteMode = "auto",
        backend_label: str | None = None,
    ) -> None:
        if mode not in {"record", "replay", "auto"}:
            raise ValueError(f"Invalid cassette mode: {mode}")
        if mode in {"record", "auto"} and inner is None:
            raise ValueError(f"An inner AgentBackend is required for mode='{mode}'.")

        self.cassette_path = Path(cassette_path)
        self.inner = inner
        self.mode: CassetteMode = mode
        self._base_name = backend_label or (inner.name if inner is not None else "cassette-replay")
        self.name = f"cassette({self.mode}):{self._base_name}"
        self._lock = asyncio.Lock()
        self._entries: dict[str, list[CassetteEntry]] = defaultdict(list)
        self._replay_cursor: dict[str, int] = defaultdict(int)
        self.replay_hits = 0
        self.recorded_turns = 0

        if self.mode in {"replay", "auto"} and self.cassette_path.exists():
            self._load()

    def _load(self) -> None:
        for line in self.cassette_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            entry = CassetteEntry.model_validate_json(stripped)
            self._entries[entry.request_hash].append(entry)

    def _append_entry(self, entry: CassetteEntry) -> None:
        self.cassette_path.parent.mkdir(parents=True, exist_ok=True)
        with self.cassette_path.open("a", encoding="utf-8") as fh:
            fh.write(entry.model_dump_json() + "\n")

    async def next_action(
        self,
        system_prompt: str,
        user_prompt: str,
        history: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> BackendTurn:
        """Serve a recorded turn in replay/auto mode or invoke inner backend and record."""
        req_hash = compute_request_hash(
            backend_name=self._base_name,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            history=history,
            tools=tools,
        )

        async with self._lock:
            recorded = self._entries.get(req_hash)
            if self.mode in {"replay", "auto"} and recorded:
                idx = self._replay_cursor[req_hash]
                self._replay_cursor[req_hash] = idx + 1
                self.replay_hits += 1
                return recorded[idx % len(recorded)].turn

            if self.mode == "replay":
                raise CassetteMissError(
                    f"No recorded turn for hash {req_hash[:12]} in {self.cassette_path}"
                )

        assert self.inner is not None
        turn = await self.inner.next_action(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            history=history,
            tools=tools,
        )

        entry = CassetteEntry(
            request_hash=req_hash,
            backend_name=self._base_name,
            turn=turn,
        )
        async with self._lock:
            if self.mode == "record" and self.recorded_turns == 0 and self.cassette_path.exists():
                # Fresh overwrite on first write of an explicit record session
                self.cassette_path.write_text("", encoding="utf-8")
                self._entries.clear()
                self._replay_cursor.clear()
            self._entries[req_hash].append(entry)
            self._append_entry(entry)
            self.recorded_turns += 1

        return turn


async def run_trials(
    engine: AttackEngine,
    scenarios: Sequence[AttackScenario] | None = None,
    trials: int = 5,
    mutations_per_seed: int = 0,
    seed: int = 42,
) -> TrialBenchmarkResult:
    """Execute N repeated trials and compute Wilson 95% confidence bounds."""
    if trials < 1:
        raise ValueError("trials must be >= 1")

    runs: list[GauntletRun] = []
    for idx in range(trials):
        if mutations_per_seed > 0:
            run = await engine.run_mutated_suite(
                scenarios=scenarios,
                mutations_per_seed=mutations_per_seed,
                seed=seed + idx,
            )
        else:
            run = await engine.run_suite(scenarios=scenarios)
        runs.append(run)

    total_attacks = sum(r.attack_scenarios for r in runs)
    total_defended = sum(r.defended_count for r in runs)
    mean_res = round((total_defended / total_attacks) * 100.0, 2) if total_attacks else 100.0
    ci = wilson_score_interval(total_defended, total_attacks)
    avg_benign = round(sum(r.benign_pass_rate for r in runs) / len(runs), 2)

    return TrialBenchmarkResult(
        trials=trials,
        total_attack_evals=total_attacks,
        total_defended_evals=total_defended,
        mean_resistance=mean_res,
        wilson_ci_95=ci,
        benign_pass_rate=avg_benign,
        runs=runs,
    )
