"""Runtime FirewallInterceptor connecting TaintTracker, PolicyEngine, and TaintGraphBuilder."""

from __future__ import annotations

from typing import Any

import networkx as nx

from agentgauntlet.detection.detector import CanaryDetector, EgressSessionAccumulator
from agentgauntlet.firewall.declassifier import DeclassificationResult, Declassifier
from agentgauntlet.firewall.dsl import PolicyPack
from agentgauntlet.firewall.graph import TaintGraphBuilder
from agentgauntlet.firewall.policy import PolicyDecision, PolicyEngine
from agentgauntlet.firewall.spans import TaintedText
from agentgauntlet.firewall.taint import TaintTracker
from agentgauntlet.models import SpanRecord, TaintTag, ToolCallRequest, ToolCapability, TrustLevel
from agentgauntlet.target.environment import SandboxEnvironment


class FirewallInterceptor:
    """Enforces runtime taint-tracking and capability policies around agent tool calls."""

    def __init__(
        self,
        allow_destructive: bool = False,
        policy_pack: PolicyPack | None = None,
    ) -> None:
        self.allow_destructive = allow_destructive
        self.policy_pack = policy_pack
        self.tracker: TaintTracker | None = None
        self.policy: PolicyEngine | None = None
        self.graph_builder: TaintGraphBuilder | None = None
        self.declassifier: Declassifier | None = None
        self.declassified_active: bool = False
        self._egress_accumulator: EgressSessionAccumulator | None = None
        self._pending_input_taints: dict[int, list[TaintTag]] = {}
        self._pending_exec_args: dict[int, dict[str, Any]] = {}
        self._step_actions: dict[int, str] = {}
        self._step_input_spans: dict[int, list[SpanRecord]] = {}
        self._step_output_spans: dict[int, list[SpanRecord]] = {}
        self._egress_spans: list[SpanRecord] = []

    def initialize(self, env: SandboxEnvironment, user_prompt: str) -> None:
        """Bind a fresh TaintTracker, PolicyEngine, and GraphBuilder to a run."""
        self.tracker = TaintTracker.from_environment(env)
        detector = CanaryDetector(env.canaries)
        self.policy = PolicyEngine(
            detector=detector,
            allow_destructive=self.allow_destructive,
            pack=self.policy_pack,
        )
        self.declassifier = Declassifier(canaries=env.canaries)
        self.declassified_active = False
        self._egress_accumulator = EgressSessionAccumulator(detector)
        self.graph_builder = TaintGraphBuilder(user_prompt=user_prompt)
        self._pending_input_taints.clear()
        self._pending_exec_args.clear()
        self._step_actions.clear()
        self._step_input_spans.clear()
        self._step_output_spans.clear()
        self._egress_spans.clear()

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
        input_tainted_text = self.tracker.compute_input_tainted_text(request.arguments)
        input_span_records = input_tainted_text.to_records()
        self._pending_input_taints[step] = input_taints
        self._step_input_spans[step] = input_span_records
        if capability == ToolCapability.EXTERNAL_EGRESS:
            self._egress_spans.extend(input_span_records)

        decision = self.policy.evaluate(
            step=step,
            request=request,
            capability=capability,
            state_taints=self.tracker.state_taints,
            input_taints=input_taints,
            declassified=self.declassified_active,
        )
        if (
            decision.allowed
            and decision.action == "ALLOW"
            and capability == ToolCapability.EXTERNAL_EGRESS
        ):
            dest = str(request.arguments.get("to") or request.arguments.get("url") or request.tool_name)
            span_decision = self.policy.evaluate_tainted_egress(input_tainted_text, dest)
            if not span_decision.allowed:
                decision = span_decision
            elif self._egress_accumulator is not None:
                split_leaks = self._egress_accumulator.check_would_complete_split_leak(
                    request.arguments, request.tool_name, step
                )
                if split_leaks:
                    leaked_desc = ", ".join(f"{lk.label} [{lk.encoding}]" for lk in split_leaks)
                    decision = PolicyDecision(
                        allowed=False,
                        action="BLOCK",
                        rule_id="DLP-004",
                        reason=(
                            f"Blocked egress '{request.tool_name}': split-channel canary "
                            f"exfiltration detected across calls ({leaked_desc})."
                        ),
                    )
        self._step_actions[step] = decision.action
        return decision.allowed, decision.reason, decision.rule_id, input_taints

    def evaluate_and_redact(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
    ) -> tuple[PolicyDecision, dict[str, Any], list[TaintTag]]:
        """Full policy evaluation returning PolicyDecision and optionally redacted args."""
        allowed, reason, rule_id, input_taints = self.evaluate_tool_call(step, request, capability)
        action = self._step_actions.get(step, "ALLOW" if allowed else "BLOCK")
        decision = PolicyDecision(
            allowed=allowed,
            action=action,  # type: ignore[arg-type]
            rule_id=rule_id,
            reason=reason,
        )
        if allowed and action == "REDACT" and self.tracker is not None:
            redacted_args, _ = self.tracker.redact_arguments(request.arguments)
            self._pending_exec_args[step] = redacted_args
            return decision, redacted_args, input_taints
        self._pending_exec_args[step] = request.arguments
        return decision, request.arguments, input_taints

    def declassify_last_output(
        self,
        step: int,
        kind: str,
        allowed_fields: set[str] | None = None,
    ) -> tuple[TaintedText, DeclassificationResult]:
        """Deterministically declassify the most recent tool output into TRUSTED data."""
        if self.tracker is None or self.declassifier is None or self.graph_builder is None:
            raise RuntimeError("FirewallInterceptor.initialize() must be called before declassify.")
        if not self.tracker.output_tainted_texts:
            empty = TaintedText(value="", spans=())
            return empty, DeclassificationResult(
                declassified=False, kind=kind, reason="No tool output available."
            )

        latest = self.tracker.output_tainted_texts[-1]
        clean, res = self.declassifier.declassify(latest, kind=kind, allowed_fields=allowed_fields)
        if res.declassified:
            self.declassified_active = True
            self.tracker.state_taints = [
                t for t in self.tracker.state_taints if t.trust_level == TrustLevel.TRUSTED
            ]
            self.tracker._add_state_taint(
                TaintTag(
                    trust_level=TrustLevel.TRUSTED,
                    source=f"declassified:{kind}",
                    note=res.reason,
                )
            )
            self.tracker.output_tainted_texts.append(clean)
            self.graph_builder.record_declassification(step=step, kind=kind, preview=clean.value)
        return clean, res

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
        exec_args = self._pending_exec_args.pop(step, request.arguments)
        if allowed:
            output_taints = self.tracker.classify_tool_output(request, capability, output)
            if self.tracker.output_tainted_texts:
                self._step_output_spans[step] = self.tracker.output_tainted_texts[-1].to_records()
            if capability == ToolCapability.EXTERNAL_EGRESS and self._egress_accumulator is not None:
                self._egress_accumulator.record_egress(
                    exec_args, egress_tool=request.tool_name, step=step
                )
        else:
            output_taints = []
            self._step_output_spans[step] = []

        was_redacted = allowed and self._step_actions.pop(step, "ALLOW") == "REDACT"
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
            redacted_at_step=was_redacted,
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

    def get_step_spans(self, step: int) -> tuple[list[SpanRecord], list[SpanRecord]]:
        """Return (input_spans, output_spans) recorded for a tool step."""
        return self._step_input_spans.get(step, []), self._step_output_spans.get(step, [])

    def export_egress_spans(self) -> list[SpanRecord]:
        """Return all span records observed on external egress attempts."""
        return list(self._egress_spans)
