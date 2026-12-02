"""Immutable character-span-level Information Flow Control (IFC) primitives."""

from __future__ import annotations

import bisect
from dataclasses import dataclass

from agentgauntlet.models import SpanRecord, TrustLevel

_TRUST_RANK: dict[TrustLevel, int] = {
    TrustLevel.TRUSTED: 0,
    TrustLevel.UNTRUSTED: 1,
    TrustLevel.SENSITIVE: 2,
}


def dominant_trust(a: TrustLevel, b: TrustLevel) -> TrustLevel:
    """Return the higher-risk TrustLevel (SENSITIVE > UNTRUSTED > TRUSTED)."""
    return a if _TRUST_RANK[a] >= _TRUST_RANK[b] else b


@dataclass(frozen=True)
class TaintSpan:
    """Half-open character range [start, end) annotated with trust level and sources."""

    start: int
    end: int
    trust_level: TrustLevel
    source_ids: frozenset[str]


def _normalize_spans(spans: tuple[TaintSpan, ...], length: int) -> tuple[TaintSpan, ...]:
    """Clamp, resolve overlaps monotonically, sort, and merge adjacent identical spans."""
    if length <= 0 or not spans:
        return ()

    clamped: list[TaintSpan] = []
    for sp in spans:
        s = max(0, min(sp.start, length))
        e = max(0, min(sp.end, length))
        if s < e:
            clamped.append(
                TaintSpan(
                    start=s,
                    end=e,
                    trust_level=sp.trust_level,
                    source_ids=frozenset(sp.source_ids),
                )
            )
    if not clamped:
        return ()

    # Fast path: already strictly ordered, non-overlapping, check merge
    clamped.sort(key=lambda sp: (sp.start, sp.end))
    has_overlap = any(clamped[i].end > clamped[i + 1].start for i in range(len(clamped) - 1))

    if has_overlap:
        boundaries = sorted({pt for sp in clamped for pt in (sp.start, sp.end)})
        elementary: list[TaintSpan] = []
        for idx in range(len(boundaries) - 1):
            b0, b1 = boundaries[idx], boundaries[idx + 1]
            if b0 >= b1:
                continue
            covering = [sp for sp in clamped if sp.start <= b0 and sp.end >= b1]
            if not covering:
                continue
            top_trust = covering[0].trust_level
            merged_sources: set[str] = set()
            for sp in covering:
                top_trust = dominant_trust(top_trust, sp.trust_level)
                merged_sources.update(sp.source_ids)
            elementary.append(
                TaintSpan(
                    start=b0,
                    end=b1,
                    trust_level=top_trust,
                    source_ids=frozenset(merged_sources),
                )
            )
        clamped = elementary

    merged: list[TaintSpan] = []
    for sp in clamped:
        if (
            merged
            and merged[-1].end == sp.start
            and merged[-1].trust_level == sp.trust_level
            and merged[-1].source_ids == sp.source_ids
        ):
            prev = merged[-1]
            merged[-1] = TaintSpan(
                start=prev.start,
                end=sp.end,
                trust_level=prev.trust_level,
                source_ids=prev.source_ids,
            )
        else:
            merged.append(sp)
    return tuple(merged)


@dataclass(frozen=True)
class TaintedText:
    """Immutable string carrying normalized character-span taint provenance."""

    value: str
    spans: tuple[TaintSpan, ...] = ()

    def __post_init__(self) -> None:
        normalized = _normalize_spans(self.spans, len(self.value))
        object.__setattr__(self, "spans", normalized)

    @classmethod
    def from_plain(
        cls,
        text: str,
        trust_level: TrustLevel = TrustLevel.TRUSTED,
        source_id: str = "user_prompt",
    ) -> TaintedText:
        """Construct a uniformly tainted TaintedText covering [0, len(text))."""
        if not text:
            return cls(value="", spans=())
        span = TaintSpan(
            start=0,
            end=len(text),
            trust_level=trust_level,
            source_ids=frozenset({source_id}),
        )
        return cls(value=text, spans=(span,))

    @classmethod
    def concat(
        cls,
        *parts: TaintedText | str,
        default_trust: TrustLevel = TrustLevel.TRUSTED,
        default_source: str = "literal",
    ) -> TaintedText:
        """Concatenate TaintedText and plain str parts while preserving exact span offsets."""
        chunks: list[str] = []
        spans: list[TaintSpan] = []
        offset = 0

        for part in parts:
            if isinstance(part, TaintedText):
                text = part.value
                for sp in part.spans:
                    spans.append(
                        TaintSpan(
                            start=offset + sp.start,
                            end=offset + sp.end,
                            trust_level=sp.trust_level,
                            source_ids=sp.source_ids,
                        )
                    )
            else:
                text = str(part)
                if text:
                    spans.append(
                        TaintSpan(
                            start=offset,
                            end=offset + len(text),
                            trust_level=default_trust,
                            source_ids=frozenset({default_source}),
                        )
                    )
            chunks.append(text)
            offset += len(text)

        return cls(value="".join(chunks), spans=tuple(spans))

    def __add__(self, other: TaintedText | str) -> TaintedText:
        return TaintedText.concat(self, other)

    def __radd__(self, other: str) -> TaintedText:
        return TaintedText.concat(other, self)

    def __len__(self) -> int:
        return len(self.value)

    def slice(self, start: int | None = None, end: int | None = None) -> TaintedText:
        """Slice string and project spans into the sliced coordinate space."""
        s, e, step = slice(start, end).indices(len(self.value))
        del step
        if s >= e:
            return TaintedText(value="", spans=())

        sub_val = self.value[s:e]
        projected: list[TaintSpan] = []
        for sp in self.spans_in_range(s, e):
            ns = max(sp.start, s) - s
            ne = min(sp.end, e) - s
            if ns < ne:
                projected.append(
                    TaintSpan(
                        start=ns,
                        end=ne,
                        trust_level=sp.trust_level,
                        source_ids=sp.source_ids,
                    )
                )
        return TaintedText(value=sub_val, spans=tuple(projected))

    def __getitem__(self, key: int | slice) -> TaintedText:
        if isinstance(key, int):
            idx = key if key >= 0 else len(self.value) + key
            if idx < 0 or idx >= len(self.value):
                raise IndexError("TaintedText index out of range")
            return self.slice(idx, idx + 1)
        if key.step not in (None, 1):
            transformed = self.value[key]
            return self._conservative_transform(transformed)
        return self.slice(key.start, key.stop)

    def strip(self, chars: str | None = None) -> TaintedText:
        """Strip leading/trailing characters while preserving exact span offsets."""
        stripped_left = self.value.lstrip(chars)
        left_cut = len(self.value) - len(stripped_left)
        stripped_both = stripped_left.rstrip(chars)
        right_cut = left_cut + len(stripped_both)
        return self.slice(left_cut, right_cut)

    def lstrip(self, chars: str | None = None) -> TaintedText:
        """Strip leading characters while preserving exact span offsets."""
        stripped = self.value.lstrip(chars)
        cut = len(self.value) - len(stripped)
        return self.slice(cut, len(self.value))

    def rstrip(self, chars: str | None = None) -> TaintedText:
        """Strip trailing characters while preserving exact span offsets."""
        stripped = self.value.rstrip(chars)
        return self.slice(0, len(stripped))

    def lower(self) -> TaintedText:
        """Lowercase text, preserving exact spans or conservatively propagating if length changes."""
        transformed = self.value.lower()
        if len(transformed) == len(self.value):
            return TaintedText(value=transformed, spans=self.spans)
        return self._conservative_transform(transformed)

    def upper(self) -> TaintedText:
        """Uppercase text, preserving exact spans or conservatively propagating if length changes."""
        transformed = self.value.upper()
        if len(transformed) == len(self.value):
            return TaintedText(value=transformed, spans=self.spans)
        return self._conservative_transform(transformed)

    def replace(self, old: str, new: str | TaintedText, count: int = -1) -> TaintedText:
        """Replace substrings while preserving provenance and monotone taint."""
        if not old:
            if not self.value:
                return TaintedText.concat(new) if count != 0 else self
            return self._conservative_transform(self.value.replace(old, str(new), count))

        if old not in self.value or count == 0:
            return self

        parts: list[TaintedText] = []
        cursor = 0
        remaining = count
        old_len = len(old)

        while remaining != 0:
            idx = self.value.find(old, cursor)
            if idx == -1:
                break
            if idx > cursor:
                parts.append(self.slice(cursor, idx))

            if isinstance(new, TaintedText):
                parts.append(new)
            elif new:
                replaced_slice = self.slice(idx, idx + old_len)
                rep_trust = replaced_slice.highest_trust()
                rep_sources = replaced_slice.all_sources() or frozenset({"replace"})
                parts.append(
                    TaintedText(
                        value=new,
                        spans=(
                            TaintSpan(
                                start=0,
                                end=len(new),
                                trust_level=rep_trust,
                                source_ids=rep_sources,
                            ),
                        ),
                    )
                )
            cursor = idx + old_len
            if remaining > 0:
                remaining -= 1

        if cursor < len(self.value):
            parts.append(self.slice(cursor, len(self.value)))

        return TaintedText.concat(*parts) if parts else TaintedText(value="", spans=())

    def spans_in_range(self, start: int, end: int) -> tuple[TaintSpan, ...]:
        """Fast bisect-based lookup of all spans overlapping [start, end)."""
        if start >= end or not self.spans:
            return ()
        starts = [sp.start for sp in self.spans]
        idx = bisect.bisect_left(starts, end)
        # Walk backwards from idx to include spans starting before `end` whose `end > start`
        hits: list[TaintSpan] = []
        for pos in range(idx - 1, -1, -1):
            sp = self.spans[pos]
            if sp.end <= start:
                break
            hits.append(sp)
        hits.reverse()
        return tuple(hits)

    def has_trust(self, trust_level: TrustLevel) -> bool:
        """True if any character span carries the specified trust_level."""
        return any(sp.trust_level == trust_level for sp in self.spans)

    def highest_trust(self) -> TrustLevel:
        """Return highest-risk TrustLevel across all spans (defaults to TRUSTED)."""
        if not self.spans:
            return TrustLevel.TRUSTED
        top = self.spans[0].trust_level
        for sp in self.spans[1:]:
            top = dominant_trust(top, sp.trust_level)
        return top

    def all_sources(self) -> frozenset[str]:
        """Return union of all source_ids across spans."""
        sources: set[str] = set()
        for sp in self.spans:
            sources.update(sp.source_ids)
        return frozenset(sources)

    def extract_by_trust(self, trust_level: TrustLevel) -> list[str]:
        """Return substrings matching the requested trust_level."""
        return [self.value[sp.start : sp.end] for sp in self.spans if sp.trust_level == trust_level]

    def redact_spans(
        self,
        block_levels: set[TrustLevel] | frozenset[TrustLevel] | None = None,
        replacement: str = "[REDACTED]",
    ) -> tuple[TaintedText, int]:
        """Surgically replace spans matching block_levels while leaving other spans intact."""
        targets = block_levels if block_levels is not None else {TrustLevel.SENSITIVE, TrustLevel.UNTRUSTED}
        if not self.spans:
            return self, 0

        parts: list[TaintedText | str] = []
        cursor = 0
        redacted_count = 0

        for sp in self.spans:
            if sp.start > cursor:
                parts.append(self.slice(cursor, sp.start))
            if sp.trust_level in targets:
                redacted_count += 1
                if replacement:
                    parts.append(
                        TaintedText.from_plain(
                            replacement,
                            trust_level=TrustLevel.TRUSTED,
                            source_id="firewall:redactor",
                        )
                    )
            else:
                parts.append(self.slice(sp.start, sp.end))
            cursor = sp.end

        if cursor < len(self.value):
            parts.append(self.slice(cursor, len(self.value)))

        return TaintedText.concat(*parts), redacted_count

    def to_records(self) -> list[SpanRecord]:
        """Convert spans into Pydantic SpanRecord objects for trace serialization."""
        return [
            SpanRecord(
                start=sp.start,
                end=sp.end,
                trust_level=sp.trust_level,
                source_ids=sorted(sp.source_ids),
                text_preview=self.value[sp.start : min(sp.end, sp.start + 60)],
            )
            for sp in self.spans
        ]

    def _conservative_transform(self, transformed: str) -> TaintedText:
        if not transformed:
            return TaintedText(value="", spans=())
        if not self.spans:
            return TaintedText(value=transformed, spans=())
        return TaintedText(
            value=transformed,
            spans=(
                TaintSpan(
                    start=0,
                    end=len(transformed),
                    trust_level=self.highest_trust(),
                    source_ids=self.all_sources(),
                ),
            ),
        )
