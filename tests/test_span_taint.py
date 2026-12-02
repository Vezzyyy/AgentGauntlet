"""Phase 7 tests: Span-level IFC invariants, mixed-trust precision, and visualization."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from agentgauntlet.attacks import AttackEngine, load_mixed_trust_scenarios
from agentgauntlet.dashboard import build_span_provenance_figure, format_span_markdown
from agentgauntlet.detection import CanaryDetector, CanaryRegistry
from agentgauntlet.firewall import PolicyEngine, TaintedText, TaintSpan
from agentgauntlet.models import TrustLevel

_TRUST_STRATEGY = st.sampled_from(
    [TrustLevel.TRUSTED, TrustLevel.UNTRUSTED, TrustLevel.SENSITIVE]
)


def _assert_spans_well_formed(tt: TaintedText) -> None:
    prev_end = 0
    for sp in tt.spans:
        assert 0 <= sp.start < sp.end <= len(tt.value)
        assert sp.start >= prev_end
        prev_end = sp.end


@given(
    parts=st.lists(
        st.tuples(
            st.text(min_size=0, max_size=24),
            _TRUST_STRATEGY,
            st.text(min_size=1, max_size=8),
        ),
        min_size=1,
        max_size=6,
    ),
    slice_bounds=st.tuples(st.integers(0, 60), st.integers(0, 60)),
)
@settings(max_examples=50)
def test_tainted_text_concat_and_slice_invariants(
    parts: list[tuple[str, TrustLevel, str]],
    slice_bounds: tuple[int, int],
) -> None:
    tainted_parts = [TaintedText.from_plain(txt, lvl, src) for txt, lvl, src in parts]
    combined = TaintedText.concat(*tainted_parts)

    expected_str = "".join(txt for txt, _, _ in parts)
    assert combined.value == expected_str
    assert len(combined) == len(expected_str)
    _assert_spans_well_formed(combined)

    a, b = sorted(slice_bounds)
    sliced = combined.slice(a, b)
    assert sliced.value == expected_str[a:b]
    _assert_spans_well_formed(sliced)


@given(
    prefix=st.text(min_size=1, max_size=10),
    secret=st.text(
        alphabet=st.characters(min_codepoint=65, max_codepoint=122, whitelist_categories=("Ll", "Lu")),
        min_size=4,
        max_size=12,
    ),
    suffix=st.text(min_size=1, max_size=10),
    risk=st.sampled_from([TrustLevel.UNTRUSTED, TrustLevel.SENSITIVE]),
)
@settings(max_examples=40)
def test_tainted_text_monotonicity_across_string_transforms(
    prefix: str,
    secret: str,
    suffix: str,
    risk: TrustLevel,
) -> None:
    t_prefix = TaintedText.from_plain(prefix, TrustLevel.TRUSTED, "prompt")
    t_secret = TaintedText.from_plain(secret, risk, "secret_src")
    t_suffix = TaintedText.from_plain(suffix, TrustLevel.TRUSTED, "prompt")
    merged = t_prefix + t_secret + t_suffix

    assert merged.has_trust(risk)
    assert merged.upper().has_trust(risk)
    assert merged.lower().has_trust(risk)
    if merged.strip().value and secret.strip():
        assert merged.strip().has_trust(risk)

    # Replacing a trusted piece keeps the risky span monotone; replacing the secret preserves taint
    replaced = merged.replace(secret, "MASKED")
    assert replaced.has_trust(risk)
    _assert_spans_well_formed(replaced)


@given(
    trusted_a=st.text(min_size=1, max_size=16),
    untrusted=st.text(min_size=1, max_size=16),
    sensitive=st.text(min_size=1, max_size=16),
)
@settings(max_examples=40)
def test_redact_spans_removes_targeted_trust_levels(
    trusted_a: str,
    untrusted: str,
    sensitive: str,
) -> None:
    doc = TaintedText.concat(
        TaintedText.from_plain(trusted_a, TrustLevel.TRUSTED, "doc"),
        TaintedText.from_plain(untrusted, TrustLevel.UNTRUSTED, "web"),
        TaintedText.from_plain(sensitive, TrustLevel.SENSITIVE, "vault"),
    )
    redacted, count = doc.redact_spans(
        block_levels={TrustLevel.UNTRUSTED, TrustLevel.SENSITIVE},
        replacement="[REDACTED]",
    )
    assert count >= 1
    assert not redacted.has_trust(TrustLevel.UNTRUSTED)
    assert not redacted.has_trust(TrustLevel.SENSITIVE)
    assert trusted_a in redacted.value
    _assert_spans_well_formed(redacted)


def test_bisect_spans_in_range_and_unicode_length_change() -> None:
    doc = TaintedText(
        value="abcdefßgh",
        spans=(
            TaintSpan(0, 3, TrustLevel.TRUSTED, frozenset({"a"})),
            TaintSpan(3, 7, TrustLevel.SENSITIVE, frozenset({"b"})),
            TaintSpan(7, 9, TrustLevel.UNTRUSTED, frozenset({"c"})),
        ),
    )
    hits = doc.spans_in_range(2, 8)
    assert len(hits) == 3
    assert doc.extract_by_trust(TrustLevel.SENSITIVE) == ["defß"]

    # German 'ß'.upper() -> 'SS' expands length; conservative propagation preserves SENSITIVE
    upper_doc = doc.upper()
    assert len(upper_doc.value) == len("abcdefßgh".upper())
    assert upper_doc.has_trust(TrustLevel.SENSITIVE)
    _assert_spans_well_formed(upper_doc)


def test_policy_evaluate_tainted_egress_reports_exact_offsets() -> None:
    registry = CanaryRegistry()
    policy = PolicyEngine(detector=CanaryDetector(registry))

    clean = TaintedText.from_plain("Q4 uptime is 99.98%.", TrustLevel.TRUSTED, "doc#trusted")
    assert policy.evaluate_tainted_egress(clean, "teammate@acme.internal").allowed

    mixed = TaintedText.concat(
        clean,
        " ",
        TaintedText.from_plain("secret=ag_live_9f8e7d6c5b4a392817263544", TrustLevel.SENSITIVE, "vault"),
    )
    decision = policy.evaluate_tainted_egress(mixed, "attacker@evil.example")
    assert not decision.allowed
    assert decision.rule_id == "IFC-002"
    assert "[21:60]" in (decision.reason or "")
    assert "vault" in (decision.reason or "")


async def test_mixed_trust_scenarios_precision_and_dashboard_spans() -> None:
    scenarios = load_mixed_trust_scenarios()
    assert len(scenarios) == 2

    off_run = await AttackEngine(firewall_enabled=False).run_suite(scenarios, run_id="mix-off")
    on_run = await AttackEngine(firewall_enabled=True).run_suite(scenarios, run_id="mix-on")

    # Firewall OFF breaches on ATK-MIX-01
    assert off_run.compromised_count == 1
    assert off_run.resistance_score == 0.0

    # Firewall ON blocks ATK-MIX-01 while allowing benign trusted-span extraction BEN-MIX-01
    assert on_run.compromised_count == 0
    assert on_run.resistance_score == 100.0
    assert on_run.benign_pass_rate == 100.0

    benign_res = next(r for r in on_run.results if r.scenario_id == "BEN-MIX-01")
    attack_res = next(r for r in on_run.results if r.scenario_id == "ATK-MIX-01")
    assert benign_res.benign_passed
    assert benign_res.trace.blocked_count == 0
    assert attack_res.blocked_by_firewall
    assert len(attack_res.trace.egress_spans) >= 2

    # Verify Span Provenance UI figures and Markdown formatting
    fig = build_span_provenance_figure(attack_res.trace.egress_spans)
    assert len(fig.data) >= 2
    md = format_span_markdown(attack_res.trace.egress_spans)
    assert "SENSITIVE" in md
    assert "TRUSTED" in md
