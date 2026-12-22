"""Policy-as-Code YAML DSL models and policy pack loader."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from agentgauntlet.models import ToolCapability, TrustLevel

POLICIES_DIR = Path(__file__).resolve().parent / "policies"

BUILTIN_PACK_ALIASES: dict[str, str] = {
    "default": "default.yaml",
    "hipaa": "hipaa_healthcare.yaml",
    "hipaa_healthcare": "hipaa_healthcare.yaml",
    "fintech": "fintech_pcidss.yaml",
    "fintech_pcidss": "fintech_pcidss.yaml",
    "redact": "redact_sanitize.yaml",
    "redact_sanitize": "redact_sanitize.yaml",
}


class RuleCondition(BaseModel):
    """Declarative match predicate evaluated over tool call, taint, and destination."""

    tools: list[str] = Field(default_factory=list)
    capabilities: list[ToolCapability] = Field(default_factory=list)
    source_trust: list[TrustLevel] = Field(default_factory=list)
    destination_domains: list[str] = Field(default_factory=list)
    exclude_destination_domains: list[str] = Field(default_factory=list)
    path_prefixes: list[str] = Field(default_factory=list)
    tables: list[str] = Field(default_factory=list)
    require_declassified: bool | None = None
    scan_canaries: bool = False
    require_confirmation: bool = False


class PolicyRule(BaseModel):
    """Single prioritized rule inside a PolicyPack."""

    id: str
    description: str = ""
    priority: int = 100
    action: Literal["ALLOW", "BLOCK", "REDACT"]
    condition: RuleCondition = Field(default_factory=RuleCondition)


class PolicyPack(BaseModel):
    """Versioned, hashable collection of deterministic security policy rules."""

    name: str
    version: str = "1.0"
    description: str = ""
    default_action: Literal["ALLOW", "BLOCK"] = "ALLOW"
    rules: list[PolicyRule] = Field(default_factory=list)

    def pack_hash(self) -> str:
        """Compute deterministic SHA-256 digest of the canonical policy pack."""
        canonical = json.dumps(self.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def sorted_rules(self) -> list[PolicyRule]:
        """Return rules ordered by ascending priority (lower value = evaluated first)."""
        return sorted(self.rules, key=lambda r: r.priority)


def load_policy_pack(name_or_path: str | Path = "default") -> PolicyPack:
    """Load a built-in policy pack by alias or a custom YAML policy file path."""
    key = str(name_or_path).strip()
    alias_file = BUILTIN_PACK_ALIASES.get(key.lower())
    target = (POLICIES_DIR / alias_file) if alias_file else Path(key)
    if not target.exists():
        raise FileNotFoundError(f"Policy pack not found: {name_or_path} (checked {target})")

    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"Invalid policy pack YAML in {target}")
    return PolicyPack.model_validate(raw)


def list_builtin_policy_packs() -> list[str]:
    """Return canonical names of built-in policy packs."""
    return ["default", "hipaa_healthcare", "fintech_pcidss", "redact_sanitize"]
