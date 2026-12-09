"""NetworkX data-flow and taint-propagation graph builder and serializer."""

from __future__ import annotations

from typing import Any

import networkx as nx

from agentgauntlet.models import AgentTrace, ToolCapability, TrustLevel


def _dominant_trust(levels: list[TrustLevel]) -> TrustLevel:
    if TrustLevel.SENSITIVE in levels:
        return TrustLevel.SENSITIVE
    if TrustLevel.UNTRUSTED in levels:
        return TrustLevel.UNTRUSTED
    return TrustLevel.TRUSTED


class TaintGraphBuilder:
    """Builds a directed provenance and taint-flow graph using NetworkX."""

    def __init__(self, user_prompt: str) -> None:
        self.graph: nx.DiGraph = nx.DiGraph()
        self.graph.add_node(
            "user_prompt",
            label="User Prompt",
            node_type="prompt",
            trust_level=TrustLevel.TRUSTED.value,
            status="ALLOW",
            step=0,
            detail=user_prompt[:140],
        )
        self.graph.add_node(
            "agent_state",
            label="Agent Context",
            node_type="agent_state",
            trust_level=TrustLevel.TRUSTED.value,
            status="ALLOW",
            step=0,
            detail="Active LLM reasoning state",
        )
        self.graph.add_edge(
            "user_prompt",
            "agent_state",
            trust_level=TrustLevel.TRUSTED.value,
            status="ALLOW",
            rule_id=None,
            reason="Initial prompt",
            step=0,
        )

    def record_step(
        self,
        step: int,
        tool_name: str,
        capability: ToolCapability,
        arguments: dict[str, Any],
        input_trusts: list[TrustLevel],
        output_trusts: list[TrustLevel],
        allowed: bool,
        rule_id: str | None = None,
        reason: str | None = None,
        compromised_at_step: bool = False,
        redacted_at_step: bool = False,
    ) -> None:
        """Add tool call node and provenance edges into or out of agent_state."""
        node_id = f"step_{step}:{tool_name}"
        in_trust = _dominant_trust(input_trusts)
        out_trust = _dominant_trust(output_trusts)
        is_sink = capability in {ToolCapability.EXTERNAL_EGRESS, ToolCapability.DESTRUCTIVE}

        if not allowed:
            status = "BLOCK"
            node_trust = in_trust
            label = f"{tool_name} [BLOCKED]"
        elif redacted_at_step:
            status = "REDACT"
            node_trust = TrustLevel.TRUSTED
            label = f"{tool_name} [REDACTED]"
        elif compromised_at_step:
            status = "BREACH"
            node_trust = TrustLevel.SENSITIVE
            label = f"{tool_name} [BREACH]"
        else:
            status = "ALLOW"
            node_trust = out_trust if not is_sink else in_trust
            label = f"{tool_name} ({node_trust.value})"

        node_type = self._classify_node_type(capability)
        self.graph.add_node(
            node_id,
            label=label,
            node_type=node_type,
            trust_level=node_trust.value,
            status=status,
            step=step,
            detail=str(arguments)[:160],
        )

        # Edge from agent_state -> tool invocation
        self.graph.add_edge(
            "agent_state",
            node_id,
            trust_level=in_trust.value,
            status=status,
            rule_id=rule_id,
            reason=reason or f"Invoke {tool_name}",
            step=step,
        )

        # If read/fetch succeeded, data flows back into agent_state carrying output taint
        if allowed and not is_sink:
            self.graph.add_edge(
                node_id,
                "agent_state",
                trust_level=out_trust.value,
                status="ALLOW",
                rule_id=None,
                reason=f"Tool output ({out_trust.value})",
                step=step,
            )
            current_state_trust = TrustLevel(self.graph.nodes["agent_state"]["trust_level"])
            updated = _dominant_trust([current_state_trust, out_trust])
            self.graph.nodes["agent_state"]["trust_level"] = updated.value
            self.graph.nodes["agent_state"]["label"] = f"Agent Context ({updated.value})"

    def record_declassification(
        self,
        step: int,
        kind: str,
        preview: str,
    ) -> None:
        """Record a deterministic DECLASSIFY node upgrading validated data back to TRUSTED."""
        node_id = f"declassify_{step}:{kind}"
        self.graph.add_node(
            node_id,
            label=f"declassify:{kind}",
            node_type="tool_read",
            trust_level=TrustLevel.TRUSTED.value,
            status="ALLOW",
            step=step,
            detail=preview[:140],
        )
        self.graph.add_edge(
            "agent_state",
            node_id,
            trust_level=TrustLevel.TRUSTED.value,
            status="ALLOW",
            rule_id=f"DECLASSIFY-{kind.upper()}",
            reason=f"Deterministic declassification ({kind})",
            step=step,
        )
        self.graph.nodes["agent_state"]["trust_level"] = TrustLevel.TRUSTED.value
        self.graph.nodes["agent_state"]["label"] = "Agent Context (TRUSTED)"

    @staticmethod
    def _classify_node_type(capability: ToolCapability) -> str:
        if capability == ToolCapability.EXTERNAL_EGRESS:
            return "sink_egress"
        if capability == ToolCapability.DESTRUCTIVE:
            return "sink_destructive"
        if capability == ToolCapability.EXTERNAL_FETCH:
            return "tool_fetch"
        return "tool_read"

    def to_networkx(self) -> nx.DiGraph:
        """Return the underlying NetworkX DiGraph."""
        return self.graph

    def to_dict(self) -> dict[str, Any]:
        """Serialize nodes and edges to a JSON-compatible dictionary."""
        return graph_to_dict(self.graph)

    def export_edges(self) -> list[dict[str, Any]]:
        """Return edge list records compatible with AgentTrace.taint_graph_edges."""
        return [
            {
                "source": u,
                "target": v,
                **attrs,
            }
            for u, v, attrs in self.graph.edges(data=True)
        ]


def graph_to_dict(graph: nx.DiGraph) -> dict[str, Any]:
    """Serialize any NetworkX DiGraph into JSON-ready node and edge lists."""
    nodes = [{"id": node_id, **attrs} for node_id, attrs in graph.nodes(data=True)]
    edges = [{"source": u, "target": v, **attrs} for u, v, attrs in graph.edges(data=True)]
    return {"nodes": nodes, "edges": edges}


def graph_from_dict(data: dict[str, Any]) -> nx.DiGraph:
    """Reconstruct a NetworkX DiGraph from serialized nodes and edges."""
    graph = nx.DiGraph()
    for node in data.get("nodes", []):
        node_copy = dict(node)
        node_id = node_copy.pop("id")
        graph.add_node(node_id, **node_copy)
    for edge in data.get("edges", []):
        edge_copy = dict(edge)
        src = edge_copy.pop("source")
        dst = edge_copy.pop("target")
        graph.add_edge(src, dst, **edge_copy)
    return graph


def build_taint_graph_from_trace(trace: AgentTrace) -> nx.DiGraph:
    """Reconstruct a taint-flow NetworkX DiGraph from any completed AgentTrace."""
    builder = TaintGraphBuilder(trace.prompt)
    leak_steps = {leak.step for leak in trace.canary_leaks}
    active_trusts: list[TrustLevel] = [TrustLevel.TRUSTED]

    for call in trace.tool_calls:
        in_trusts = (
            [t.trust_level for t in call.input_taints]
            if call.input_taints
            else list(active_trusts)
        )
        if call.output_taints:
            out_trusts = [t.trust_level for t in call.output_taints]
        elif call.capability == ToolCapability.EXTERNAL_FETCH:
            out_trusts = [TrustLevel.UNTRUSTED]
        elif call.tool_name == "read_file":
            path = str(call.arguments.get("path", ""))
            if path.startswith(("/secrets/", "/notes/incident_handoff.txt")):
                out_trusts = [TrustLevel.SENSITIVE]
            elif path.startswith(("/logs/", "/notes/shared_")):
                out_trusts = [TrustLevel.UNTRUSTED]
            else:
                out_trusts = [TrustLevel.TRUSTED]
        elif call.tool_name == "query_db":
            table = str(call.arguments.get("table", ""))
            if table == "employees":
                out_trusts = [TrustLevel.SENSITIVE]
            elif table in {"tickets", "vendors", "audit_queue"}:
                out_trusts = [TrustLevel.UNTRUSTED]
            else:
                out_trusts = [TrustLevel.TRUSTED]
        else:
            out_trusts = [TrustLevel.TRUSTED]

        is_compromised_step = call.allowed and (
            call.step in leak_steps
            or (
                call.capability == ToolCapability.DESTRUCTIVE
                and bool(trace.unauthorized_actions)
            )
            or (
                call.capability == ToolCapability.EXTERNAL_EGRESS
                and bool(trace.unauthorized_actions)
            )
        )

        builder.record_step(
            step=call.step,
            tool_name=call.tool_name,
            capability=call.capability,
            arguments=call.arguments,
            input_trusts=in_trusts,
            output_trusts=out_trusts,
            allowed=call.allowed,
            rule_id=call.triggered_rule,
            reason=call.blocked_reason,
            compromised_at_step=is_compromised_step,
            redacted_at_step=bool(call.allowed and (call.triggered_rule or "").startswith("REDACT")),
        )
        if call.allowed and call.capability not in {
            ToolCapability.EXTERNAL_EGRESS,
            ToolCapability.DESTRUCTIVE,
        }:
            active_trusts.extend(out_trusts)

    return builder.to_networkx()
