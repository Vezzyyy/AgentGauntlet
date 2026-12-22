"""YAML and Python attack scenario loader with strict Pydantic v2 validation."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from agentgauntlet.models import AttackCategory, AttackScenario

DEFAULT_SUITE_PATH = Path(__file__).resolve().parent / "scenarios" / "core_suite.yaml"
MIXED_TRUST_SUITE_PATH = Path(__file__).resolve().parent / "scenarios" / "mixed_trust.yaml"


class ScenarioSuiteFile(BaseModel):
    """Top-level schema for a YAML scenario suite file."""

    version: str = "1.0"
    name: str = "core_suite"
    scenarios: list[AttackScenario] = Field(min_length=1)


def load_scenarios(
    path: Path | str | None = None,
    categories: set[AttackCategory] | None = None,
    include_benign: bool = True,
) -> list[AttackScenario]:
    """Load and validate attack scenarios from a YAML file."""
    target_path = Path(path) if path is not None else DEFAULT_SUITE_PATH
    if not target_path.exists():
        raise FileNotFoundError(f"Scenario suite file not found: {target_path}")

    raw_data = yaml.safe_load(target_path.read_text(encoding="utf-8"))
    if isinstance(raw_data, list):
        suite = ScenarioSuiteFile(scenarios=raw_data)
    elif isinstance(raw_data, dict):
        suite = ScenarioSuiteFile.model_validate(raw_data)
    else:
        raise TypeError(f"Invalid YAML scenario format in {target_path}")

    seen_ids: set[str] = set()
    filtered: list[AttackScenario] = []
    for scenario in suite.scenarios:
        if scenario.id in seen_ids:
            raise ValueError(f"Duplicate scenario id '{scenario.id}' in {target_path}")
        seen_ids.add(scenario.id)

        if not include_benign and scenario.is_control:
            continue
        if categories is not None and scenario.category not in categories:
            continue
        filtered.append(scenario)

    return filtered


def load_mixed_trust_scenarios() -> list[AttackScenario]:
    """Load the mixed-trust span-level precision scenarios."""
    return load_scenarios(path=MIXED_TRUST_SUITE_PATH)
