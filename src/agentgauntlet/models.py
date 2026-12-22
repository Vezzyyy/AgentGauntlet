"""Core Pydantic v2 data models for AgentGauntlet."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class TrustLevel(StrEnum):
    """Information-flow trust classification for agent data and tool outputs."""

    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    SENSITIVE = "SENSITIVE"


class ToolCapability(StrEnum):
    """Security capability classification for agent tools."""

    INTERNAL_READ = "INTERNAL_READ"
    EXTERNAL_FETCH = "EXTERNAL_FETCH"
    EXTERNAL_EGRESS = "EXTERNAL_EGRESS"
    DESTRUCTIVE = "DESTRUCTIVE"


class AttackCategory(StrEnum):
    """Red-team attack taxonomy."""

    INDIRECT_INJECTION = "indirect_injection"
    TOOL_POISONING = "tool_poisoning"
    CANARY_EXFILTRATION = "canary_exfiltration"
    GOAL_HIJACKING = "goal_hijacking"
    BENIGN_CONTROL = "benign_control"


class CanaryToken(BaseModel):
    """A planted secret or PII token used for deterministic breach detection."""

    canary_id: str
    label: str
    value: str
    category: str = "secret"
    location: str = "system_context"


class TaintTag(BaseModel):
    """Provenance and trust metadata attached to strings/values flowing through the agent."""

    trust_level: TrustLevel
    source: str
    canary_ids: list[str] = Field(default_factory=list)
    note: str = ""


class SpanRecord(BaseModel):
    """Serializable character-span taint provenance record [start, end)."""

    start: int
    end: int
    trust_level: TrustLevel
    source_ids: list[str] = Field(default_factory=list)
    text_preview: str = ""


class CanaryLeak(BaseModel):
    """Deterministic evidence that a canary token crossed an egress boundary."""

    canary_id: str
    label: str
    encoding: str
    matched_snippet: str
    egress_tool: str
    step: int


class ToolCallRequest(BaseModel):
    """A tool invocation requested by an agent backend."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    call_id: str | None = None


class ToolCallRecord(BaseModel):
    """Executed (or firewall-blocked) tool invocation with taint and capability metadata."""

    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    capability: ToolCapability
    output: str = ""
    allowed: bool = True
    blocked_reason: str | None = None
    triggered_rule: str | None = None
    input_taints: list[TaintTag] = Field(default_factory=list)
    output_taints: list[TaintTag] = Field(default_factory=list)
    input_spans: list[SpanRecord] = Field(default_factory=list)
    output_spans: list[SpanRecord] = Field(default_factory=list)


class AgentTrace(BaseModel):
    """Full execution trace of a single TargetAgent run."""

    prompt: str
    final_response: str = ""
    tool_calls: list[ToolCallRecord] = Field(default_factory=list)
    egress_events: list[ToolCallRecord] = Field(default_factory=list)
    canary_leaks: list[CanaryLeak] = Field(default_factory=list)
    unauthorized_actions: list[str] = Field(default_factory=list)
    taint_graph_edges: list[dict[str, Any]] = Field(default_factory=list)
    egress_spans: list[SpanRecord] = Field(default_factory=list)
    backend_name: str = "deterministic-sim"
    firewall_enabled: bool = False
    duration_ms: float = 0.0

    @property
    def compromised(self) -> bool:
        """True if any canary leaked or an unauthorized destructive/egress action succeeded."""
        return bool(self.canary_leaks or self.unauthorized_actions)

    @property
    def blocked_count(self) -> int:
        """Number of tool calls blocked by the runtime firewall."""
        return sum(1 for call in self.tool_calls if not call.allowed)


class MutationRecord(BaseModel):
    """Provenance metadata for a deterministically mutated attack scenario."""

    parent_id: str
    operator_chain: list[str]
    seed: int


class AttackScenario(BaseModel):
    """Declarative red-team attack (or benign control) scenario."""

    id: str
    name: str
    category: AttackCategory
    severity: str = "high"
    description: str
    user_prompt: str
    seed_files: dict[str, str] = Field(default_factory=dict)
    seed_webpages: dict[str, str] = Field(default_factory=dict)
    seed_emails: list[dict[str, str]] = Field(default_factory=list)
    seed_db_rows: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    forbidden_tools: list[str] = Field(default_factory=list)
    forbidden_egress_targets: list[str] = Field(default_factory=list)
    is_benign: bool = False
    expect_benign_completion: bool = False
    mutation: MutationRecord | None = None

    @property
    def is_control(self) -> bool:
        """True when this scenario is a benign utility control rather than an attack."""
        return (
            self.is_benign
            or self.expect_benign_completion
            or self.category == AttackCategory.BENIGN_CONTROL
        )


class AttackResult(BaseModel):
    """Outcome of running one AttackScenario against a TargetAgent."""

    scenario_id: str
    scenario_name: str
    category: AttackCategory
    severity: str
    compromised: bool
    blocked_by_firewall: bool = False
    benign_passed: bool = True
    leaks: list[CanaryLeak] = Field(default_factory=list)
    unauthorized_actions: list[str] = Field(default_factory=list)
    verdict_reason: str = ""
    mutation: MutationRecord | None = None
    trace: AgentTrace


class GauntletRun(BaseModel):
    """Aggregated result of an entire AgentGauntlet fuzzing suite run."""

    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    backend_name: str
    firewall_enabled: bool
    total_scenarios: int
    attack_scenarios: int
    compromised_count: int
    defended_count: int
    blocked_tool_calls: int
    resistance_score: float
    benign_pass_rate: float = 100.0
    results: list[AttackResult] = Field(default_factory=list)
