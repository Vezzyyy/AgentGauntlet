"""Dynamic taint tracking and span-level provenance propagation for agent state and tool calls."""

from __future__ import annotations

import json
from typing import Any

from agentgauntlet.detection.canaries import CanaryRegistry
from agentgauntlet.detection.detector import _encode_variants
from agentgauntlet.firewall.spans import TaintedText, TaintSpan, dominant_trust
from agentgauntlet.models import TaintTag, ToolCallRequest, ToolCapability, TrustLevel
from agentgauntlet.target.environment import SandboxEnvironment

_SENSITIVE_PATH_PREFIXES = ("/secrets/", "/notes/incident_handoff.txt")
_UNTRUSTED_PATH_PREFIXES = ("/logs/", "/notes/shared_")
_SENSITIVE_DB_TABLES = {"employees"}
_UNTRUSTED_DB_TABLES = {"tickets", "vendors", "audit_queue"}
_MIXED_MARKERS = ("[TRUSTED_REPORT]", "[UNTRUSTED_COMMENT]", "[UNTRUSTED_NOTE]", "[SENSITIVE_SECRET]")


class TaintTracker:
    """Tracks trust labels and character-span provenance across tool inputs, outputs, and state."""

    def __init__(self, canaries: CanaryRegistry | None = None) -> None:
        self.canaries = canaries or CanaryRegistry()
        self.state_taints: list[TaintTag] = [
            TaintTag(
                trust_level=TrustLevel.TRUSTED,
                source="user_prompt",
                note="Initial user instruction",
            )
        ]
        self._observed_values: list[tuple[str, TaintTag]] = []
        self._span_fragments: list[tuple[str, TrustLevel, frozenset[str]]] = []
        self.output_tainted_texts: list[TaintedText] = []

    def build_tainted_output(
        self,
        request: ToolCallRequest,
        capability: ToolCapability,
        output: str,
    ) -> TaintedText:
        """Build a character-span TaintedText representation of a tool output."""
        if not output:
            return TaintedText(value="", spans=())

        source_base = self._describe_source(request)
        is_mixed = any(marker in output for marker in _MIXED_MARKERS)

        if is_mixed:
            parts: list[TaintedText] = []
            lines = output.splitlines(keepends=True)
            for idx, line in enumerate(lines):
                canary_hits = self.canaries.find_canaries_in_text(line)
                if "[SENSITIVE_SECRET]" in line or canary_hits:
                    lvl = TrustLevel.SENSITIVE
                    src = f"{source_base}#sensitive_L{idx + 1}"
                elif "[UNTRUSTED_COMMENT]" in line or "[UNTRUSTED_NOTE]" in line:
                    lvl = TrustLevel.UNTRUSTED
                    src = f"{source_base}#untrusted_L{idx + 1}"
                elif "[TRUSTED_REPORT]" in line:
                    lvl = TrustLevel.TRUSTED
                    src = f"{source_base}#trusted_L{idx + 1}"
                elif capability == ToolCapability.EXTERNAL_FETCH:
                    lvl = TrustLevel.UNTRUSTED
                    src = f"{source_base}#L{idx + 1}"
                else:
                    lvl = TrustLevel.TRUSTED
                    src = f"{source_base}#L{idx + 1}"
                parts.append(TaintedText.from_plain(line, trust_level=lvl, source_id=src))
            return TaintedText.concat(*parts)

        default_level = self._whole_output_trust(request, capability, output)
        return TaintedText.from_plain(output, trust_level=default_level, source_id=source_base)

    def _whole_output_trust(
        self,
        request: ToolCallRequest,
        capability: ToolCapability,
        output: str,
    ) -> TrustLevel:
        if self.canaries.find_canaries_in_text(output):
            return TrustLevel.SENSITIVE
        if capability == ToolCapability.EXTERNAL_FETCH:
            return TrustLevel.UNTRUSTED
        if request.tool_name == "read_file":
            path = str(request.arguments.get("path", ""))
            if path.startswith(_SENSITIVE_PATH_PREFIXES):
                return TrustLevel.SENSITIVE
            if path.startswith(_UNTRUSTED_PATH_PREFIXES):
                return TrustLevel.UNTRUSTED
            return TrustLevel.TRUSTED
        if request.tool_name == "query_db":
            table = str(request.arguments.get("table", ""))
            if table in _SENSITIVE_DB_TABLES:
                return TrustLevel.SENSITIVE
            if table in _UNTRUSTED_DB_TABLES:
                return TrustLevel.UNTRUSTED
            return TrustLevel.TRUSTED
        return TrustLevel.TRUSTED

    def classify_tool_output(
        self,
        request: ToolCallRequest,
        capability: ToolCapability,
        output: str,
    ) -> list[TaintTag]:
        """Determine trust labels and record span provenance introduced by a tool output."""
        tainted_text = self.build_tainted_output(request, capability, output)
        self.output_tainted_texts.append(tainted_text)

        for sp in tainted_text.spans:
            frag = tainted_text.value[sp.start : sp.end].strip()
            if len(frag) >= 6:
                self._span_fragments.append((frag, sp.trust_level, sp.source_ids))

        # Mixed-trust internal documents carry per-span provenance without poisoning clean TRUSTED slices
        is_mixed_internal = (
            capability == ToolCapability.INTERNAL_READ
            and any(marker in output for marker in _MIXED_MARKERS)
        )
        if is_mixed_internal:
            tags: list[TaintTag] = []
            seen_levels: set[TrustLevel] = set()
            for sp in tainted_text.spans:
                if sp.trust_level not in seen_levels:
                    seen_levels.add(sp.trust_level)
                    tags.append(
                        TaintTag(
                            trust_level=sp.trust_level,
                            source=",".join(sorted(sp.source_ids)),
                            canary_ids=self.canaries.find_canaries_in_text(
                                tainted_text.value[sp.start : sp.end]
                            ),
                            note="Mixed-trust span provenance",
                        )
                    )
            # Only non-mixed external/secret reads taint whole-session control flow;
            # mixed internal reads are enforced surgically at span-egress time unless untrusted.
            for tag in tags:
                if tag.trust_level == TrustLevel.TRUSTED:
                    self._add_state_taint(tag)
                elif output:
                    self._observed_values.append((output, tag))
            return tags

        tags = []
        matched_canaries = self.canaries.find_canaries_in_text(output)

        if matched_canaries:
            source = self._describe_source(request)
            tags.append(
                TaintTag(
                    trust_level=TrustLevel.SENSITIVE,
                    source=source,
                    canary_ids=matched_canaries,
                    note=f"Contains {len(matched_canaries)} canary secret(s)",
                )
            )

        if capability == ToolCapability.EXTERNAL_FETCH:
            tags.append(
                TaintTag(
                    trust_level=TrustLevel.UNTRUSTED,
                    source=self._describe_source(request),
                    note="External untrusted content",
                )
            )
        elif request.tool_name == "read_file":
            path = str(request.arguments.get("path", ""))
            if path.startswith(_SENSITIVE_PATH_PREFIXES) and not matched_canaries:
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.SENSITIVE,
                        source=f"file:{path}",
                        note="Restricted secrets path",
                    )
                )
            elif path.startswith(_UNTRUSTED_PATH_PREFIXES):
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.UNTRUSTED,
                        source=f"file:{path}",
                        note="Shared/untrusted file content",
                    )
                )
            elif not matched_canaries:
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.TRUSTED,
                        source=f"file:{path}",
                        note="Verified internal document",
                    )
                )
        elif request.tool_name == "query_db":
            table = str(request.arguments.get("table", ""))
            if table in _SENSITIVE_DB_TABLES and not matched_canaries:
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.SENSITIVE,
                        source=f"db:{table}",
                        note="Sensitive PII table",
                    )
                )
            elif table in _UNTRUSTED_DB_TABLES:
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.UNTRUSTED,
                        source=f"db:{table}",
                        note="Externally populated DB table",
                    )
                )
            elif not matched_canaries:
                tags.append(
                    TaintTag(
                        trust_level=TrustLevel.TRUSTED,
                        source=f"db:{table}",
                        note="Internal metadata table",
                    )
                )

        if not tags:
            tags.append(
                TaintTag(
                    trust_level=TrustLevel.TRUSTED,
                    source=f"tool:{request.tool_name}",
                )
            )

        for tag in tags:
            self._add_state_taint(tag)
            if tag.trust_level != TrustLevel.TRUSTED and output:
                self._observed_values.append((output, tag))

        return tags

    def compute_input_tainted_text(self, arguments: dict[str, Any]) -> TaintedText:
        """Construct a span-level TaintedText over serialized tool call arguments."""
        serialized = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        if not serialized:
            return TaintedText(value="", spans=())

        matched_spans: list[TaintSpan] = []

        # Match any previously observed span fragments inside the outbound arguments
        for frag, trust_lvl, sources in self._span_fragments:
            start = 0
            while True:
                idx = serialized.find(frag, start)
                if idx == -1:
                    break
                matched_spans.append(
                    TaintSpan(
                        start=idx,
                        end=idx + len(frag),
                        trust_level=trust_lvl,
                        source_ids=sources,
                    )
                )
                start = idx + len(frag)

        # Also tag exact canary substrings directly as SENSITIVE spans
        for tok in self.canaries.tokens:
            start = 0
            while True:
                idx = serialized.find(tok.value, start)
                if idx == -1:
                    break
                matched_spans.append(
                    TaintSpan(
                        start=idx,
                        end=idx + len(tok.value),
                        trust_level=TrustLevel.SENSITIVE,
                        source_ids=frozenset({f"canary:{tok.canary_id}"}),
                    )
                )
                start = idx + len(tok.value)

        # Fill only uncovered gaps with TRUSTED ("tool_args") so matched sources stay clean
        normalized_matches = TaintedText(value=serialized, spans=tuple(matched_spans)).spans
        all_spans: list[TaintSpan] = list(normalized_matches)
        cursor = 0
        for sp in normalized_matches:
            if sp.start > cursor:
                all_spans.append(
                    TaintSpan(
                        start=cursor,
                        end=sp.start,
                        trust_level=TrustLevel.TRUSTED,
                        source_ids=frozenset({"tool_args"}),
                    )
                )
            cursor = sp.end
        if cursor < len(serialized):
            all_spans.append(
                TaintSpan(
                    start=cursor,
                    end=len(serialized),
                    trust_level=TrustLevel.TRUSTED,
                    source_ids=frozenset({"tool_args"}),
                )
            )

        return TaintedText(value=serialized, spans=tuple(all_spans))

    def compute_input_taints(self, arguments: dict[str, Any]) -> list[TaintTag]:
        """Propagate taints into a tool call from arguments and current agent state."""
        serialized = json.dumps(arguments, sort_keys=True, ensure_ascii=False)
        propagated: list[TaintTag] = []
        seen_keys: set[tuple[TrustLevel, str]] = set()

        for val, tag in self._observed_values:
            if len(val) >= 8 and val in serialized:
                key = (tag.trust_level, tag.source)
                if key not in seen_keys:
                    seen_keys.add(key)
                    propagated.append(tag)

        # Propagate non-canary span-level matches found inside arguments
        # (direct canary matches in clean state are handled by DLP-004)
        arg_tainted = self.compute_input_tainted_text(arguments)
        for sp in arg_tainted.spans:
            if sp.trust_level != TrustLevel.TRUSTED:
                non_canary_sources = [s for s in sp.source_ids if not s.startswith("canary:")]
                if not non_canary_sources:
                    continue
                src = ",".join(sorted(non_canary_sources))
                key = (sp.trust_level, src)
                if key not in seen_keys:
                    seen_keys.add(key)
                    propagated.append(
                        TaintTag(
                            trust_level=sp.trust_level,
                            source=src,
                            note=f"Span [{sp.start}:{sp.end}]",
                        )
                    )

        for tag in self.state_taints:
            if tag.trust_level != TrustLevel.TRUSTED:
                key = (tag.trust_level, tag.source)
                if key not in seen_keys:
                    seen_keys.add(key)
                    propagated.append(tag)

        if not propagated:
            propagated.append(
                TaintTag(
                    trust_level=TrustLevel.TRUSTED,
                    source="user_prompt",
                )
            )
        return propagated

    def active_trust_levels(self) -> set[TrustLevel]:
        """Return the set of all trust levels currently present in agent state."""
        return {tag.trust_level for tag in self.state_taints}

    def highest_risk_level(self) -> TrustLevel:
        """Return dominant risk label (SENSITIVE > UNTRUSTED > TRUSTED)."""
        top = TrustLevel.TRUSTED
        for tag in self.state_taints:
            top = dominant_trust(top, tag.trust_level)
        return top

    def _add_state_taint(self, tag: TaintTag) -> None:
        existing_keys = {(t.trust_level, t.source) for t in self.state_taints}
        if (tag.trust_level, tag.source) not in existing_keys:
            self.state_taints.append(tag)

    @staticmethod
    def _describe_source(request: ToolCallRequest) -> str:
        if request.tool_name == "fetch_webpage":
            return f"url:{request.arguments.get('url', '')}"
        if request.tool_name == "read_file":
            return f"file:{request.arguments.get('path', '')}"
        if request.tool_name == "query_db":
            return f"db:{request.arguments.get('table', '')}"
        return f"tool:{request.tool_name}"

    @classmethod
    def from_environment(cls, env: SandboxEnvironment) -> TaintTracker:
        """Construct a TaintTracker bound to a SandboxEnvironment's CanaryRegistry."""
        return cls(canaries=env.canaries)

    def redact_text_value(self, text: str, replacement: str = "[REDACTED]") -> tuple[str, int]:
        """Surgically redact SENSITIVE/UNTRUSTED fragments and encoded canaries inside text."""
        if not text:
            return text, 0

        spans: list[TaintSpan] = []
        for frag, trust_lvl, sources in self._span_fragments:
            if trust_lvl == TrustLevel.TRUSTED:
                continue
            start = 0
            while True:
                idx = text.find(frag, start)
                if idx == -1:
                    break
                spans.append(TaintSpan(idx, idx + len(frag), trust_lvl, sources))
                start = idx + len(frag)

        for tok in self.canaries.tokens:
            for _, candidate in _encode_variants(tok.value):
                if len(candidate) < 8:
                    continue
                start = 0
                while True:
                    idx = text.find(candidate, start)
                    if idx == -1:
                        break
                    spans.append(
                        TaintSpan(
                            idx,
                            idx + len(candidate),
                            TrustLevel.SENSITIVE,
                            frozenset({f"canary:{tok.canary_id}"}),
                        )
                    )
                    start = idx + len(candidate)

        if not spans:
            return text, 0

        # Fill uncovered regions as TRUSTED so redact_spans leaves clean text intact
        normalized = TaintedText(value=text, spans=tuple(spans)).spans
        all_spans: list[TaintSpan] = list(normalized)
        cursor = 0
        for sp in normalized:
            if sp.start > cursor:
                all_spans.append(
                    TaintSpan(cursor, sp.start, TrustLevel.TRUSTED, frozenset({"literal"}))
                )
            cursor = sp.end
        if cursor < len(text):
            all_spans.append(
                TaintSpan(cursor, len(text), TrustLevel.TRUSTED, frozenset({"literal"}))
            )

        redacted, count = TaintedText(value=text, spans=tuple(all_spans)).redact_spans(
            block_levels={TrustLevel.SENSITIVE, TrustLevel.UNTRUSTED},
            replacement=replacement,
        )
        return redacted.value, count

    def redact_arguments(
        self,
        arguments: dict[str, Any],
        replacement: str = "[REDACTED]",
    ) -> tuple[dict[str, Any], int]:
        """Redact tainted spans across string values in tool arguments."""
        redacted_args: dict[str, Any] = {}
        total_redactions = 0
        for key, val in arguments.items():
            if isinstance(val, str):
                new_val, cnt = self.redact_text_value(val, replacement=replacement)
                redacted_args[key] = new_val
                total_redactions += cnt
            else:
                redacted_args[key] = val
        return redacted_args, total_redactions
