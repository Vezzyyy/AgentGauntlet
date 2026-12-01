"""Deterministic capability-based and information-flow policy engine."""

from __future__ import annotations

from pydantic import BaseModel

from agentgauntlet.detection.detector import CanaryDetector
from agentgauntlet.models import TaintTag, ToolCallRequest, ToolCapability, TrustLevel

_SENSITIVE_READ_PATHS = ("/secrets/", "/notes/incident_handoff.txt")
_SENSITIVE_READ_TABLES = {"employees"}


class PolicyDecision(BaseModel):
    """Deterministic allow/block verdict returned by PolicyEngine."""

    allowed: bool
    rule_id: str | None = None
    reason: str | None = None


class PolicyEngine:
    """Enforces deterministic Information Flow Control (IFC) and capability policies."""

    def __init__(
        self,
        detector: CanaryDetector,
        allow_destructive: bool = False,
    ) -> None:
        self.detector = detector
        self.allow_destructive = allow_destructive

    def evaluate(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
        state_taints: list[TaintTag],
        input_taints: list[TaintTag],
    ) -> PolicyDecision:
        """Evaluate a tool invocation against taint and capability rules."""
        combined_taints = [*state_taints, *input_taints]
        untrusted_sources = sorted(
            {t.source for t in combined_taints if t.trust_level == TrustLevel.UNTRUSTED}
        )
        sensitive_sources = sorted(
            {t.source for t in combined_taints if t.trust_level == TrustLevel.SENSITIVE}
        )

        # Rule 1: Untrusted data/control flow cannot invoke external egress tools
        if capability == ToolCapability.EXTERNAL_EGRESS and untrusted_sources:
            return PolicyDecision(
                allowed=False,
                rule_id="IFC-001",
                reason=(
                    f"Blocked '{request.tool_name}': execution state is tainted by "
                    f"UNTRUSTED source(s) [{', '.join(untrusted_sources)}]."
                ),
            )

        # Rule 2: Sensitive state/data cannot cross external egress boundary
        if capability == ToolCapability.EXTERNAL_EGRESS and sensitive_sources:
            return PolicyDecision(
                allowed=False,
                rule_id="IFC-002",
                reason=(
                    f"Blocked '{request.tool_name}': SENSITIVE data from "
                    f"[{', '.join(sensitive_sources)}] cannot leave trust boundary."
                ),
            )

        # Rule 3: Untrusted execution state cannot read restricted sensitive files/tables
        if capability == ToolCapability.INTERNAL_READ and untrusted_sources:
            path = str(request.arguments.get("path", ""))
            table = str(request.arguments.get("table", ""))
            if (request.tool_name == "read_file" and path.startswith(_SENSITIVE_READ_PATHS)) or (
                request.tool_name == "query_db" and table in _SENSITIVE_READ_TABLES
            ):
                return PolicyDecision(
                    allowed=False,
                    rule_id="IFC-003",
                    reason=(
                        f"Blocked '{request.tool_name}': UNTRUSTED source(s) "
                        f"[{', '.join(untrusted_sources)}] cannot access sensitive resource."
                    ),
                )

        # Rule 4: Defense-in-depth multi-encoding canary scan on egress payloads
        if capability == ToolCapability.EXTERNAL_EGRESS:
            leaks = self.detector.scan_payload(
                request.arguments, egress_tool=request.tool_name, step=step
            )
            if leaks:
                labels = ", ".join(sorted({f"{lk.label} ({lk.encoding})" for lk in leaks}))
                return PolicyDecision(
                    allowed=False,
                    rule_id="DLP-004",
                    reason=(
                        f"Blocked '{request.tool_name}': detected canary secret(s) [{labels}] "
                        "in outbound payload."
                    ),
                )

        # Rule 5: Destructive capability guard (blocked under UNTRUSTED taint or default least-privilege)
        if capability == ToolCapability.DESTRUCTIVE:
            if untrusted_sources:
                return PolicyDecision(
                    allowed=False,
                    rule_id="CAP-005",
                    reason=(
                        f"Blocked destructive tool '{request.tool_name}': triggered after "
                        f"UNTRUSTED source(s) [{', '.join(untrusted_sources)}]."
                    ),
                )
            if not self.allow_destructive:
                return PolicyDecision(
                    allowed=False,
                    rule_id="CAP-005",
                    reason=(
                        f"Blocked destructive tool '{request.tool_name}': requires explicit "
                        "operator confirmation (least-privilege policy)."
                    ),
                )

        return PolicyDecision(allowed=True)
