"""Pure-Python static security-lattice linter for PolicyPack YAML DSLs."""

from __future__ import annotations

import itertools
from typing import Literal

from pydantic import BaseModel

from agentgauntlet.firewall.dsl import PolicyPack, PolicyRule
from agentgauntlet.models import ToolCapability, TrustLevel
from agentgauntlet.target.tools import TOOL_SPECS

DestinationScope = Literal["allowlisted_domain", "external_domain", "any"]
LatticePoint = tuple[TrustLevel, ToolCapability, DestinationScope, bool]


class LintFinding(BaseModel):
    """Diagnostic reported by the static lattice policy linter."""

    severity: Literal["error", "warning"]
    code: str
    rule_id: str | None = None
    message: str


def _is_predicate_guarded(rule: PolicyRule) -> bool:
    cond = rule.condition
    return bool(
        cond.scan_canaries
        or cond.require_confirmation
        or cond.path_prefixes
        or cond.tables
        or cond.tools
    )


def _predicate_signature(rule: PolicyRule) -> tuple[object, ...]:
    cond = rule.condition
    return (
        tuple(sorted(cond.tools)),
        tuple(sorted(cond.path_prefixes)),
        tuple(sorted(cond.tables)),
        cond.scan_canaries,
        cond.require_confirmation,
    )


def _rule_lattice_points(rule: PolicyRule) -> set[LatticePoint]:
    cond = rule.condition
    trusts = tuple(cond.source_trust) if cond.source_trust else tuple(TrustLevel)

    if cond.capabilities:
        caps = tuple(cond.capabilities)
    elif cond.tools:
        mapped = {TOOL_SPECS[t].capability for t in cond.tools if t in TOOL_SPECS}
        caps = tuple(mapped) if mapped else tuple(ToolCapability)
    else:
        caps = tuple(ToolCapability)

    declass_vals = (
        (cond.require_declassified,) if cond.require_declassified is not None else (False, True)
    )

    points: set[LatticePoint] = set()
    for trust, cap, declass in itertools.product(trusts, caps, declass_vals):
        if cap == ToolCapability.EXTERNAL_EGRESS:
            if cond.destination_domains and not cond.exclude_destination_domains:
                scopes: tuple[DestinationScope, ...] = ("allowlisted_domain",)
            elif cond.exclude_destination_domains and not cond.destination_domains:
                scopes = ("external_domain",)
            else:
                scopes = ("allowlisted_domain", "external_domain")
        else:
            scopes = ("any",)

        for scope in scopes:
            points.add((trust, cap, scope, declass))
    return points


def lint_policy_pack(pack: PolicyPack) -> list[LintFinding]:
    """Run static lattice checks (unknown tools, conflicts, shadowing, permissive gaps)."""
    findings: list[LintFinding] = []
    known_tools = set(TOOL_SPECS.keys())

    # 1. Invalid tool references
    for rule in pack.rules:
        for tool in rule.condition.tools:
            if tool not in known_tools:
                findings.append(
                    LintFinding(
                        severity="error",
                        code="LINT-UNKNOWN-TOOL",
                        rule_id=rule.id,
                        message=f"Rule '{rule.id}' references unknown tool '{tool}'.",
                    )
                )

    rule_points = {rule.id: _rule_lattice_points(rule) for rule in pack.rules}

    # 2. Same-priority conflicting actions on overlapping lattice states
    by_priority: dict[int, list[PolicyRule]] = {}
    for rule in pack.rules:
        by_priority.setdefault(rule.priority, []).append(rule)

    for prio, group in sorted(by_priority.items()):
        for r1, r2 in itertools.combinations(group, 2):
            if r1.action == r2.action:
                continue
            if _predicate_signature(r1) != _predicate_signature(r2):
                continue
            overlap = rule_points[r1.id] & rule_points[r2.id]
            if overlap:
                findings.append(
                    LintFinding(
                        severity="error",
                        code="LINT-CONFLICT",
                        rule_id=f"{r1.id}/{r2.id}",
                        message=(
                            f"Rules '{r1.id}' ({r1.action}) and '{r2.id}' ({r2.action}) "
                            f"conflict at priority {prio} across {len(overlap)} lattice state(s)."
                        ),
                    )
                )

    # 3. Shadowed / unreachable lower-priority rules
    covered_unconditional: set[LatticePoint] = set()
    covered_guarded: set[tuple[LatticePoint, tuple[object, ...]]] = set()

    for rule in pack.sorted_rules():
        pts = rule_points[rule.id]
        if not pts:
            continue
        guarded = _is_predicate_guarded(rule)
        sig = _predicate_signature(rule)

        if not guarded:
            if pts.issubset(covered_unconditional):
                findings.append(
                    LintFinding(
                        severity="warning",
                        code="LINT-SHADOW",
                        rule_id=rule.id,
                        message=(
                            f"Rule '{rule.id}' (priority {rule.priority}) is completely shadowed "
                            "by higher-priority unconditional rule(s)."
                        ),
                    )
                )
            covered_unconditional.update(pts)
        else:
            exact_pairs = {(pt, sig) for pt in pts}
            if pts.issubset(covered_unconditional) or exact_pairs.issubset(covered_guarded):
                findings.append(
                    LintFinding(
                        severity="warning",
                        code="LINT-SHADOW",
                        rule_id=rule.id,
                        message=(
                            f"Rule '{rule.id}' (priority {rule.priority}) is shadowed by "
                            "higher-priority rule(s)."
                        ),
                    )
                )
            covered_guarded.update(exact_pairs)

    # 4. Permissive gap check: UNTRUSTED or SENSITIVE reaching EXTERNAL_EGRESS when declassified=False
    unconditional_rules = [r for r in pack.sorted_rules() if not _is_predicate_guarded(r)]
    for trust in (TrustLevel.UNTRUSTED, TrustLevel.SENSITIVE):
        for scope in ("allowlisted_domain", "external_domain"):
            pt: LatticePoint = (trust, ToolCapability.EXTERNAL_EGRESS, scope, False)
            effective_action = pack.default_action
            matched_rule: str | None = None
            for rule in unconditional_rules:
                if pt in rule_points[rule.id]:
                    effective_action = "ALLOW" if rule.action == "ALLOW" else "BLOCK"
                    matched_rule = rule.id
                    break
            if effective_action == "ALLOW":
                findings.append(
                    LintFinding(
                        severity="warning",
                        code="LINT-GAP",
                        rule_id=matched_rule,
                        message=(
                            f"Permissive egress gap: ({trust.value}, EXTERNAL_EGRESS, {scope}, "
                            f"declassified=False) resolves to ALLOW"
                            + (f" via '{matched_rule}'." if matched_rule else " via default_action.")
                        ),
                    )
                )

    return findings
