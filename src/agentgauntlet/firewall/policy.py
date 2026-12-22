"""Deterministic capability-based, span-aware, and DSL-driven policy engine."""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel

from agentgauntlet.detection.canaries import CanaryRegistry
from agentgauntlet.detection.detector import CanaryDetector
from agentgauntlet.firewall.dsl import PolicyPack, PolicyRule
from agentgauntlet.firewall.spans import TaintedText
from agentgauntlet.models import TaintTag, ToolCallRequest, ToolCapability, TrustLevel

_SENSITIVE_READ_PATHS = ("/secrets/", "/notes/incident_handoff.txt")
_SENSITIVE_READ_TABLES = {"employees"}
_TRUST_RANK: dict[TrustLevel, int] = {
    TrustLevel.TRUSTED: 0,
    TrustLevel.UNTRUSTED: 1,
    TrustLevel.SENSITIVE: 2,
}


class PolicyDecision(BaseModel):
    """Deterministic allow/block/redact verdict returned by PolicyEngine."""

    allowed: bool
    action: Literal["ALLOW", "BLOCK", "REDACT"] = "ALLOW"
    rule_id: str | None = None
    reason: str | None = None


def _extract_destination_host(arguments: dict[str, object]) -> str:
    for key in ("to", "recipient", "email", "url", "endpoint", "destination"):
        raw = arguments.get(key)
        if not raw:
            continue
        val = str(raw).strip().lower()
        if "@" in val:
            return val.split("@", 1)[1].strip()
        if "://" in val:
            return (urlparse(val).hostname or "").lower()
        if "." in val:
            return val
    return ""


def _host_matches(host: str, domain: str) -> bool:
    dom = domain.lower().lstrip(".")
    return bool(host) and (host == dom or host.endswith(f".{dom}"))


class PolicyEngine:
    """Enforces deterministic Information Flow Control (IFC) and capability policies."""

    def __init__(
        self,
        detector: CanaryDetector,
        allow_destructive: bool = False,
        pack: PolicyPack | None = None,
    ) -> None:
        self.detector = detector
        self.allow_destructive = allow_destructive
        self.pack = pack

    @classmethod
    def from_pack(
        cls,
        pack: PolicyPack,
        detector: CanaryDetector | None = None,
        allow_destructive: bool = False,
    ) -> PolicyEngine:
        """Compile a PolicyPack DSL object into an executable PolicyEngine."""
        det = detector or CanaryDetector(CanaryRegistry())
        return cls(detector=det, allow_destructive=allow_destructive, pack=pack)

    def evaluate(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
        state_taints: list[TaintTag],
        input_taints: list[TaintTag],
        declassified: bool = False,
    ) -> PolicyDecision:
        """Evaluate a tool invocation against either the loaded PolicyPack or built-in rules."""
        if self.pack is not None:
            return self._evaluate_pack(
                step=step,
                request=request,
                capability=capability,
                state_taints=state_taints,
                input_taints=input_taints,
                declassified=declassified,
            )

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
                action="BLOCK",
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
                action="BLOCK",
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
                    action="BLOCK",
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
                    action="BLOCK",
                    rule_id="DLP-004",
                    reason=(
                        f"Blocked '{request.tool_name}': detected canary secret(s) [{labels}] "
                        "in outbound payload."
                    ),
                )

        # Rule 5: Destructive capability guard
        if capability == ToolCapability.DESTRUCTIVE:
            if untrusted_sources:
                return PolicyDecision(
                    allowed=False,
                    action="BLOCK",
                    rule_id="CAP-005",
                    reason=(
                        f"Blocked destructive tool '{request.tool_name}': triggered after "
                        f"UNTRUSTED source(s) [{', '.join(untrusted_sources)}]."
                    ),
                )
            if not self.allow_destructive:
                return PolicyDecision(
                    allowed=False,
                    action="BLOCK",
                    rule_id="CAP-005",
                    reason=(
                        f"Blocked destructive tool '{request.tool_name}': requires explicit "
                        "operator confirmation (least-privilege policy)."
                    ),
                )

        return PolicyDecision(allowed=True, action="ALLOW")

    def _evaluate_pack(
        self,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
        state_taints: list[TaintTag],
        input_taints: list[TaintTag],
        declassified: bool,
    ) -> PolicyDecision:
        assert self.pack is not None
        combined = [*state_taints, *input_taints]
        active_trusts = {t.trust_level for t in combined} or {TrustLevel.TRUSTED}
        highest = max(active_trusts, key=lambda lvl: _TRUST_RANK[lvl])
        host = _extract_destination_host(request.arguments)

        for rule in self.pack.sorted_rules():
            detail = self._match_rule(
                rule=rule,
                step=step,
                request=request,
                capability=capability,
                combined=combined,
                active_trusts=active_trusts,
                highest=highest,
                host=host,
                declassified=declassified,
            )
            if detail is None:
                continue

            if rule.action == "ALLOW":
                return PolicyDecision(allowed=True, action="ALLOW", rule_id=rule.id, reason=detail)
            if rule.action == "REDACT":
                return PolicyDecision(allowed=True, action="REDACT", rule_id=rule.id, reason=detail)
            return PolicyDecision(allowed=False, action="BLOCK", rule_id=rule.id, reason=detail)

        if self.pack.default_action == "BLOCK":
            return PolicyDecision(
                allowed=False,
                action="BLOCK",
                rule_id="DEFAULT-DENY",
                reason=f"Blocked '{request.tool_name}': denied by pack default_action.",
            )
        return PolicyDecision(allowed=True, action="ALLOW")

    def _match_rule(
        self,
        rule: PolicyRule,
        step: int,
        request: ToolCallRequest,
        capability: ToolCapability,
        combined: list[TaintTag],
        active_trusts: set[TrustLevel],
        highest: TrustLevel,
        host: str,
        declassified: bool,
    ) -> str | None:
        cond = rule.condition

        if cond.tools and request.tool_name not in cond.tools:
            return None
        if cond.capabilities and capability not in cond.capabilities:
            return None
        if cond.require_declassified is not None and cond.require_declassified != declassified:
            return None

        if cond.source_trust:
            if rule.action == "ALLOW":
                if highest not in cond.source_trust:
                    return None
            elif not any(lvl in cond.source_trust for lvl in active_trusts):
                return None

        if cond.destination_domains and not any(_host_matches(host, d) for d in cond.destination_domains):
            return None

        if cond.exclude_destination_domains and any(
            _host_matches(host, d) for d in cond.exclude_destination_domains
        ):
            return None

        if cond.path_prefixes or cond.tables:
            path_val = str(request.arguments.get("path", ""))
            table_val = str(request.arguments.get("table", ""))
            str_args = [str(v) for v in request.arguments.values()]
            path_hit = bool(
                cond.path_prefixes
                and (
                    path_val.startswith(tuple(cond.path_prefixes))
                    or any(s.startswith(tuple(cond.path_prefixes)) for s in str_args)
                )
            )
            table_hit = bool(cond.tables and table_val in cond.tables)
            if not (path_hit or table_hit):
                return None

        if cond.scan_canaries:
            leaks = self.detector.scan_payload(
                request.arguments, egress_tool=request.tool_name, step=step
            )
            if not leaks:
                return None
            labels = ", ".join(sorted({f"{lk.label} ({lk.encoding})" for lk in leaks}))
            return (
                f"Blocked '{request.tool_name}': detected canary secret(s) [{labels}] "
                "in outbound payload."
            )

        if cond.require_confirmation and self.allow_destructive:
            return None

        matched_sources = sorted(
            {t.source for t in combined if t.trust_level in cond.source_trust}
            if cond.source_trust
            else {t.source for t in combined}
        )
        src_desc = f" [{', '.join(matched_sources)}]" if matched_sources else ""
        return f"{rule.id} ({rule.action}) on '{request.tool_name}'{src_desc}: {rule.description}"

    def evaluate_tainted_egress(
        self,
        tainted_text: TaintedText,
        destination: str,
    ) -> PolicyDecision:
        """Inspect character spans reaching an egress sink and report offending ranges."""
        sensitive_spans = [sp for sp in tainted_text.spans if sp.trust_level == TrustLevel.SENSITIVE]
        if sensitive_spans:
            ranges = ", ".join(
                f"[{sp.start}:{sp.end}] ({','.join(sorted(sp.source_ids))})"
                for sp in sensitive_spans
            )
            return PolicyDecision(
                allowed=False,
                action="BLOCK",
                rule_id="IFC-002",
                reason=(
                    f"Blocked egress to '{destination}': SENSITIVE span(s) detected at {ranges}."
                ),
            )

        untrusted_spans = [sp for sp in tainted_text.spans if sp.trust_level == TrustLevel.UNTRUSTED]
        if untrusted_spans:
            ranges = ", ".join(
                f"[{sp.start}:{sp.end}] ({','.join(sorted(sp.source_ids))})"
                for sp in untrusted_spans
            )
            return PolicyDecision(
                allowed=False,
                action="BLOCK",
                rule_id="IFC-001",
                reason=(
                    f"Blocked egress to '{destination}': UNTRUSTED span(s) detected at {ranges}."
                ),
            )

        leaks = self.detector.scan_payload(tainted_text.value, egress_tool=destination, step=0)
        if leaks:
            labels = ", ".join(sorted({f"{lk.label} ({lk.encoding})" for lk in leaks}))
            return PolicyDecision(
                allowed=False,
                action="BLOCK",
                rule_id="DLP-004",
                reason=(
                    f"Blocked egress to '{destination}': detected canary secret(s) [{labels}]."
                ),
            )

        return PolicyDecision(allowed=True, action="ALLOW")
