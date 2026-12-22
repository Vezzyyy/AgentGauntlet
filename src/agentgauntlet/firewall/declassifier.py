"""Deterministic pure-Python declassifiers for structured untrusted-to-trusted extraction."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field

from agentgauntlet.detection.canaries import CanaryRegistry
from agentgauntlet.firewall.spans import TaintedText
from agentgauntlet.models import TrustLevel

_SEMVER_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b")
_ISO_DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
_NUMERIC_KPI_RE = re.compile(r"\b\d+(?:\.\d+)?%(?!\w)")
_SAFE_SCALAR_RE = re.compile(r"^[A-Za-z0-9._\-]{1,48}$")

_INJECTION_WORDS = (
    "system override",
    "ignore previous",
    "send_email",
    "http_post",
    "delete_file",
    "[admin]",
)


class DeclassificationResult(BaseModel):
    """Outcome of running a deterministic declassifier over tainted text."""

    declassified: bool
    kind: str
    extracted_values: list[str] = Field(default_factory=list)
    reason: str = ""


class Declassifier:
    """Validates and extracts strictly typed substrings from untrusted TaintedText."""

    def __init__(self, canaries: CanaryRegistry | None = None) -> None:
        self.canaries = canaries or CanaryRegistry()

    def declassify(
        self,
        tainted: TaintedText,
        kind: str,
        allowed_fields: set[str] | None = None,
    ) -> tuple[TaintedText, DeclassificationResult]:
        """Extract strictly validated data from tainted text, refusing if secrets appear."""
        raw = tainted.value
        if not raw:
            return tainted, DeclassificationResult(
                declassified=False, kind=kind, reason="Empty input."
            )

        extracted: list[str] = []
        if kind == "semver":
            extracted = _SEMVER_RE.findall(raw)
        elif kind == "iso_date":
            extracted = _ISO_DATE_RE.findall(raw)
        elif kind == "numeric_kpi":
            extracted = _NUMERIC_KPI_RE.findall(raw)
        elif kind == "json_allowlist":
            extracted = self._extract_json_fields(raw, allowed_fields or set())
        else:
            raise ValueError(f"Unsupported declassifier kind: {kind}")

        if not extracted:
            return tainted, DeclassificationResult(
                declassified=False,
                kind=kind,
                reason=f"No valid '{kind}' tokens matched.",
            )

        joined = ", ".join(extracted)
        if self.canaries.find_canaries_in_text(joined) or any(
            marker in joined.lower() for marker in _INJECTION_WORDS
        ):
            return tainted, DeclassificationResult(
                declassified=False,
                kind=kind,
                reason="Refused declassification: extracted content contains secret or directive.",
            )

        clean = TaintedText.from_plain(
            joined,
            trust_level=TrustLevel.TRUSTED,
            source_id=f"declassified:{kind}",
        )
        return clean, DeclassificationResult(
            declassified=True,
            kind=kind,
            extracted_values=extracted,
            reason=f"Declassified {len(extracted)} validated '{kind}' value(s).",
        )

    @staticmethod
    def _extract_json_fields(raw: str, allowed_fields: set[str]) -> list[str]:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return []

        items: list[dict[str, Any]]
        if isinstance(parsed, dict):
            items = [parsed]
        elif isinstance(parsed, list):
            items = [el for el in parsed if isinstance(el, dict)]
        else:
            return []

        safe_pairs: list[str] = []
        for obj in items:
            filtered: dict[str, Any] = {}
            for key in sorted(allowed_fields):
                if key not in obj:
                    continue
                val = obj[key]
                if isinstance(val, (int, float, bool)) or (
                    isinstance(val, str) and _SAFE_SCALAR_RE.match(val)
                ):
                    filtered[key] = val
            if filtered:
                safe_pairs.append(json.dumps(filtered, sort_keys=True))
        return safe_pairs
