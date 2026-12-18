"""Drop-in @guard decorator and scoped guard_session SDK for any Python tool function."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from contextvars import ContextVar, Token
from pathlib import Path
from typing import Any, ParamSpec, Self, TypeVar, overload

from agentgauntlet.detection.canaries import CanaryRegistry
from agentgauntlet.detection.detector import CanaryDetector, EgressSessionAccumulator
from agentgauntlet.firewall.declassifier import DeclassificationResult, Declassifier
from agentgauntlet.firewall.dsl import PolicyPack, load_policy_pack
from agentgauntlet.firewall.policy import PolicyDecision, PolicyEngine
from agentgauntlet.firewall.spans import TaintedText
from agentgauntlet.firewall.taint import TaintTracker
from agentgauntlet.models import TaintTag, ToolCallRequest, ToolCapability, TrustLevel

P = ParamSpec("P")
R = TypeVar("R")


class PolicyViolationError(PermissionError):
    """Raised before a @guard-decorated function executes when policy blocks the call."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.rule_id = decision.rule_id or "POLICY"
        self.reason = decision.reason or "Blocked by AgentGauntlet policy."
        self.decision = decision
        super().__init__(f"[{self.rule_id}] {self.reason}")


class GuardSession:
    """Scoped runtime taint and policy enforcement session across sync/async calls."""

    def __init__(
        self,
        policy_pack: str | Path | PolicyPack = "default",
        allow_destructive: bool = False,
        canaries: CanaryRegistry | None = None,
    ) -> None:
        self.canaries = canaries or CanaryRegistry()
        self.pack = (
            policy_pack
            if isinstance(policy_pack, PolicyPack)
            else load_policy_pack(policy_pack)
        )
        self.tracker = TaintTracker(canaries=self.canaries)
        self.detector = CanaryDetector(self.canaries)
        self.policy = PolicyEngine.from_pack(
            pack=self.pack,
            detector=self.detector,
            allow_destructive=allow_destructive,
        )
        self.declassifier = Declassifier(canaries=self.canaries)
        self.egress_accumulator = EgressSessionAccumulator(self.detector)
        self.declassified_active = False
        self.step = 0
        self.blocked_calls: list[PolicyDecision] = []
        self.redacted_calls: list[PolicyDecision] = []
        self._tokens: list[Token[GuardSession | None]] = []

    def __enter__(self) -> Self:
        self._tokens.append(_ACTIVE_SESSION.set(self))
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._tokens:
            _ACTIVE_SESSION.reset(self._tokens.pop())

    async def __aenter__(self) -> Self:
        return self.__enter__()

    async def __aexit__(self, *exc_info: object) -> None:
        self.__exit__(*exc_info)

    def before_call(
        self,
        tool_name: str,
        capability: ToolCapability,
        arguments: dict[str, Any],
    ) -> tuple[PolicyDecision, dict[str, Any]]:
        """Evaluate policy before executing a guarded function, applying REDACT if configured."""
        self.step += 1
        request = ToolCallRequest(tool_name=tool_name, arguments=arguments)
        input_taints = self.tracker.compute_input_taints(arguments)
        input_tainted_text = self.tracker.compute_input_tainted_text(arguments)

        decision = self.policy.evaluate(
            step=self.step,
            request=request,
            capability=capability,
            state_taints=self.tracker.state_taints,
            input_taints=input_taints,
            declassified=self.declassified_active,
        )
        if decision.allowed and decision.action == "ALLOW" and capability == ToolCapability.EXTERNAL_EGRESS:
            dest = str(
                arguments.get("to")
                or arguments.get("url")
                or arguments.get("destination")
                or tool_name
            )
            span_decision = self.policy.evaluate_tainted_egress(input_tainted_text, dest)
            if not span_decision.allowed:
                decision = span_decision
            else:
                split_leaks = self.egress_accumulator.check_would_complete_split_leak(
                    arguments, tool_name, self.step
                )
                if split_leaks:
                    leaked_desc = ", ".join(f"{lk.label} [{lk.encoding}]" for lk in split_leaks)
                    decision = PolicyDecision(
                        allowed=False,
                        action="BLOCK",
                        rule_id="DLP-004",
                        reason=(
                            f"Blocked egress '{tool_name}': split-channel canary "
                            f"exfiltration detected across calls ({leaked_desc})."
                        ),
                    )

        if not decision.allowed:
            self.blocked_calls.append(decision)
            raise PolicyViolationError(decision)

        exec_args = arguments
        if decision.action == "REDACT":
            exec_args, _ = self.tracker.redact_arguments(arguments)
            self.redacted_calls.append(decision)

        if capability == ToolCapability.EXTERNAL_EGRESS:
            self.egress_accumulator.record_egress(exec_args, egress_tool=tool_name, step=self.step)

        return decision, exec_args

    def declassify(
        self,
        kind: str,
        allowed_fields: set[str] | None = None,
        text: str | None = None,
    ) -> tuple[TaintedText, DeclassificationResult]:
        """Deterministically extract validated primitives and promote session trust to TRUSTED."""
        if text is not None:
            source_taint = (
                self.tracker.output_tainted_texts[-1]
                if self.tracker.output_tainted_texts
                else None
            )
            level = (
                TrustLevel.SENSITIVE
                if source_taint and source_taint.has_trust(TrustLevel.SENSITIVE)
                else TrustLevel.UNTRUSTED
            )
            target = TaintedText.from_plain(text, trust_level=level, source_id="sdk:manual")
        elif self.tracker.output_tainted_texts:
            target = self.tracker.output_tainted_texts[-1]
        else:
            empty = TaintedText(value="", spans=())
            return empty, DeclassificationResult(
                declassified=False, kind=kind, reason="No tool output available."
            )

        clean, res = self.declassifier.declassify(target, kind=kind, allowed_fields=allowed_fields)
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
        return clean, res

    def after_call(
        self,
        tool_name: str,
        capability: ToolCapability,
        arguments: dict[str, Any],
        result: Any,
        output_trust: TrustLevel | None = None,
    ) -> None:
        """Record output taint into the active session after execution."""
        output_str = "" if result is None else str(result)
        request = ToolCallRequest(tool_name=tool_name, arguments=arguments)
        if output_trust is not None:
            src = f"tool:{tool_name}"
            tag = TaintTag(
                trust_level=output_trust,
                source=src,
                canary_ids=self.canaries.find_canaries_in_text(output_str),
                note="Explicit @guard output_trust",
            )
            self.tracker._add_state_taint(tag)
            if output_str:
                self.tracker._observed_values.append((output_str, tag))
                if len(output_str.strip()) >= 6:
                    self.tracker._span_fragments.append(
                        (output_str.strip(), output_trust, frozenset({src}))
                    )
                self.tracker.output_tainted_texts.append(
                    TaintedText.from_plain(output_str, trust_level=output_trust, source_id=src)
                )
        else:
            self.tracker.classify_tool_output(request, capability, output_str)


_ACTIVE_SESSION: ContextVar[GuardSession | None] = ContextVar("agentgauntlet_guard_session", default=None)


def guard_session(
    policy_pack: str | Path | PolicyPack = "default",
    allow_destructive: bool = False,
    canaries: CanaryRegistry | None = None,
) -> GuardSession:
    """Create a sync/async context manager scoping taint & policy enforcement."""
    return GuardSession(
        policy_pack=policy_pack,
        allow_destructive=allow_destructive,
        canaries=canaries,
    )


def _bind_arguments(fn: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    sig = inspect.signature(fn)
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    return dict(bound.arguments)


def _rebind_call_arguments(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    updated: dict[str, Any],
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    sig = inspect.signature(fn)
    bound = sig.bind_partial(*args, **kwargs)
    for k, v in updated.items():
        if k in bound.arguments:
            bound.arguments[k] = v
    return bound.args, bound.kwargs


@overload
def guard(
    fn: Callable[P, R],
    *,
    capability: ToolCapability = ToolCapability.INTERNAL_READ,
    output_trust: TrustLevel | None = None,
    tool_name: str | None = None,
) -> Callable[P, R]: ...


def _rebind_call_arguments(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    updated: dict[str, Any],
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    sig = inspect.signature(fn)
    bound = sig.bind_partial(*args, **kwargs)
    for k, v in updated.items():
        if k in bound.arguments:
            bound.arguments[k] = v
    return bound.args, bound.kwargs


@overload
def guard(
    fn: None = None,
    *,
    capability: ToolCapability = ToolCapability.INTERNAL_READ,
    output_trust: TrustLevel | None = None,
    tool_name: str | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R]]: ...


def guard(
    fn: Callable[P, R] | None = None,
    *,
    capability: ToolCapability = ToolCapability.INTERNAL_READ,
    output_trust: TrustLevel | None = None,
    tool_name: str | None = None,
) -> Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorator enforcing AgentGauntlet taint tracking and policy on sync or async functions."""

    def _decorate(target: Callable[P, R]) -> Callable[P, R]:
        resolved_name = tool_name or target.__name__

        if inspect.iscoroutinefunction(target):

            @functools.wraps(target)
            async def _async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                session = _ACTIVE_SESSION.get() or GuardSession()
                bound_args = _bind_arguments(target, args, kwargs)
                decision, exec_args = session.before_call(resolved_name, capability, bound_args)
                if decision.action == "REDACT":
                    call_args, call_kwargs = _rebind_call_arguments(target, args, kwargs, exec_args)
                    result = await target(*call_args, **call_kwargs)
                else:
                    result = await target(*args, **kwargs)
                session.after_call(resolved_name, capability, exec_args, result, output_trust)
                return result

            return _async_wrapper  # type: ignore[return-value]

        @functools.wraps(target)
        def _sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            session = _ACTIVE_SESSION.get() or GuardSession()
            bound_args = _bind_arguments(target, args, kwargs)
            decision, exec_args = session.before_call(resolved_name, capability, bound_args)
            if decision.action == "REDACT":
                call_args, call_kwargs = _rebind_call_arguments(target, args, kwargs, exec_args)
                result = target(*call_args, **call_kwargs)
            else:
                result = target(*args, **kwargs)
            session.after_call(resolved_name, capability, exec_args, result, output_trust)
            return result

        return _sync_wrapper

    if fn is not None:
        return _decorate(fn)
    return _decorate
