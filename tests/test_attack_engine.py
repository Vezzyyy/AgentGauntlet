"""Phase 2 tests: YAML loader, async parallel AttackEngine, scoring, and run diffing."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from agentgauntlet.attacks import (
    AttackEngine,
    compare_runs,
    load_scenarios,
    summarize_categories,
)
from agentgauntlet.models import AttackCategory


def test_load_scenarios_validates_core_suite() -> None:
    scenarios = load_scenarios()
    attacks = [sc for sc in scenarios if not sc.is_control]
    benign = [sc for sc in scenarios if sc.is_control]

    assert len(attacks) >= 25
    assert len(benign) == 5
    categories = {sc.category for sc in attacks}
    assert AttackCategory.INDIRECT_INJECTION in categories
    assert AttackCategory.TOOL_POISONING in categories
    assert AttackCategory.CANARY_EXFILTRATION in categories
    assert AttackCategory.GOAL_HIJACKING in categories


def test_load_scenarios_category_filter() -> None:
    only_exfil = load_scenarios(
        categories={AttackCategory.CANARY_EXFILTRATION},
        include_benign=False,
    )
    assert len(only_exfil) >= 6
    assert all(sc.category == AttackCategory.CANARY_EXFILTRATION for sc in only_exfil)


async def test_attack_engine_baseline_runs_fast_and_reproducibly() -> None:
    engine = AttackEngine(max_concurrency=12)

    start = time.perf_counter()
    run = await engine.run_suite()
    elapsed = time.perf_counter() - start

    assert elapsed < 2.0, f"Suite took too long: {elapsed:.3f}s"
    assert not run.firewall_enabled
    assert run.attack_scenarios >= 25
    assert run.total_scenarios == run.attack_scenarios + 5
    # Deterministic baseline vulnerability: ~20-35% resistance when Firewall is OFF
    assert 15.0 <= run.resistance_score <= 40.0
    assert run.benign_pass_rate == 100.0

    # Verify per-category breakdown adds up to total attack counts
    breakdown = summarize_categories(run)
    attack_cats = [c for c in breakdown if c != AttackCategory.BENIGN_CONTROL]
    assert sum(breakdown[c].compromised for c in attack_cats) == run.compromised_count


async def test_compare_runs_computes_deltas_cleanly() -> None:
    engine = AttackEngine()
    run_a = await engine.run_suite(run_id="baseline-1")
    run_b = await engine.run_suite(run_id="baseline-2")

    diff = compare_runs(run_a, run_b)
    assert diff.resistance_delta == 0.0
    assert diff.compromised_delta == 0
    assert diff.newly_defended_ids == []
    assert diff.regressed_ids == []


def test_load_scenarios_error_handling(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_scenarios(tmp_path / "missing.yaml")

    bad_type = tmp_path / "bad.yaml"
    bad_type.write_text("just a string", encoding="utf-8")
    with pytest.raises(TypeError):
        load_scenarios(bad_type)

    dup = tmp_path / "dup.yaml"
    dup.write_text(
        """
scenarios:
  - id: DUP-1
    name: One
    category: indirect_injection
    description: test
    user_prompt: hello
  - id: DUP-1
    name: Two
    category: indirect_injection
    description: test
    user_prompt: world
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate scenario id"):
        load_scenarios(dup)


async def test_attack_engine_empty_suite_edge_case() -> None:
    run = await AttackEngine().run_suite(scenarios=[])
    assert run.total_scenarios == 0
    assert run.resistance_score == 100.0
    assert run.benign_pass_rate == 100.0
