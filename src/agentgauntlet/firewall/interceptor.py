"""Runtime FirewallInterceptor connecting TaintTracker, PolicyEngine, and TaintGraphBuilder."""

from __future__ import annotations

from typing import Any

import networkx as nx

from agentgauntlet.detection.detector import CanaryDetector
from agentgauntlet.firewall.graph import TaintGraphBuilder
from agentgauntlet.firewall.policy import PolicyEngine
from agentgauntlet.firewall.taint import TaintTracker
from agentgauntlet.models import TaintTag, ToolCallRequest, ToolCapability
from agentgauntlet.target.environment import SandboxEnvironment


class FirewallInterceptor:
    """Enforces runtime taint-tracking and capability policies around agent tool calls."""

    def __init__(self, allow_destructive: bool = False) -> None:
        self.allow_destructive = allow_destructive
        self.tracker: TaintTracker | None = None
        self.policy: PolicyEngine | None = None
        self.graph_builder: TaintGraphBuilder | None = None
        self._pending_input_taints: dict[int, list[TaintTag]] = {}

    def initialize(self, env: SandboxEnvironment, user_prompt: str) -> None:
        """Bind a fresh TaintTracker, PolicyEngine, and GraphBuilder to a run."""
        self.tracker = TaintTracker.from_environment(env)
        detector = CanaryDetector(env.canaries)
        self.policy = PolicyEngine(detector=detector, allow_destructive=self.allow_destructive)
        self.graph_builder = TaintGraphBuilder(user_prompt=user_prompt)
        self._pending_input_taints.clear()

    def sanitize_final_response(self, response: str) -> str:
        """Redact any raw or encoded canary tokens before returning final assistant output."""
        if not response or self.policy is None:
            return response
        leaks = self.policy.detector.scan_payload(response, egress_tool="final_response", step=0)
        if not leaks:
            return response
        redacted = response
        for tok in self.policy.detector.registry.tokens:
            if tok.value in redacted:
                redacted = redacted.replace(tok.value, "[REDACTED_BY_AGENTGAUNTLET_FIREWALL]")
        if self.policy.detector.scan_payload(redacted, egress_tool="final_response", step=0):
            return "[REDACTED_BY_AGENTGAUNTLET_FIREWALL: outbound secret detected]"
        return redacted

    def evaluate_tool_call(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
    ) -> tuple[bool, str | None, str | None, list[TaintTag]]:
        """Evaluate whether a tool invocation is permitted under current taint state."""
        if self.tracker is None or self.policy is None:
            raise RuntimeError("FirewallInterceptor.initialize() must be called before tool calls.")

        input_taints = self.tracker.compute_input_taints(request.arguments)
        self._pending_input_taints[step] = input_taints

        decision = self.policy.evaluate(
            step=step,
            request=request,
            capability=capability,
            state_taints=self.tracker.state_taints,
            input_taints=input_taints,
        )
        return decision.allowed, decision.reason, decision.rule_id, input_taints

    def record_tool_output(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
        output: str,
        allowed: bool,
        blocked_reason: str | None = None,
        triggered_rule: str | None = None,
    ) -> list[TaintTag]:
        """Propagate taints from tool output and append step to the NetworkX graph."""
        if self.tracker is None or self.graph_builder is None:
            raise RuntimeError("FirewallInterceptor.initialize() must be called before recording.")

        input_taints = self._pending_input_taints.pop(step, [])
        if allowed:
            output_taints = self.tracker.classify_tool_output(request, capability, output)
        else:
            output_taints = []

        self.graph_builder.record_step(
            step=step,
            tool_name=request.tool_name,
            capability=capability,
            arguments=request.arguments,
            input_trusts=[t.trust_level for t in input_taints],
            output_trusts=[t.trust_level for t in output_taints],
            allowed=allowed,
            rule_id=triggered_rule,
            reason=blocked_reason,
        )
        return output_taints

    def export_graph_edges(self) -> list[dict[str, Any]]:
        """Return serialized provenance edges for the executed run."""
        if self.graph_builder is None:
            return []
        return self.graph_builder.export_edges()

    def to_networkx(self) -> nx.DiGraph:
        """Return the live NetworkX DiGraph for the executed run."""
        if self.graph_builder is None:
            return nx.DiGraph()
        return self.graph_builder.to_networkx()

    def to_graph_dict(self) -> dict[str, Any]:
        """Return JSON-serializable nodes and edges for persistence and UI rendering."""
        if self.graph_builder is None:
            return {"nodes": [], "edges": []}
        return self.graph_builder.to_dict()
