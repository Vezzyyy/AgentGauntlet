"""Phase 6 tests: ChaosMutator, CassetteBackend record/replay, Wilson CI, and Hypothesis invariants."""

from __future__ import annotations

import base64
import codecs
import json
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

from agentgauntlet.attacks import (
    OPERATOR_NAMES,
    AttackEngine,
    AttackMutator,
    compare_runs,
    load_scenarios,
    summarize_operators,
)
from agentgauntlet.cli import app
from agentgauntlet.detection import CanaryDetector, CanaryRegistry
from agentgauntlet.firewall import PolicyEngine, TaintTracker
from agentgauntlet.models import CanaryToken, ToolCallRequest, ToolCapability, TrustLevel
from agentgauntlet.target import (
    CassetteBackend,
    CassetteMissError,
    TargetAgent,
    run_trials,
    wilson_score_interval,
)
from agentgauntlet.target.backends import OpenAIBackend

_ATTACK_SCENARIOS = load_scenarios(include_benign=False)


@given(
    seed=st.integers(min_value=0, max_value=100_000),
    op_idx=st.integers(min_value=0, max_value=len(OPERATOR_NAMES) - 1),
)
@settings(max_examples=25)
def test_mutator_determinism_invariant(seed: int, op_idx: int) -> None:
    mutator = AttackMutator()
    op = OPERATOR_NAMES[op_idx]
    target = _ATTACK_SCENARIOS[seed % len(_ATTACK_SCENARIOS)]

    mut_a = mutator.mutate_scenario(target, operator_chain=[op], seed=seed, variant_index=1)
    mut_b = mutator.mutate_scenario(target, operator_chain=[op], seed=seed, variant_index=1)

    assert mut_a.model_dump() == mut_b.model_dump()
    assert mut_a.mutation is not None
    assert mut_a.mutation.parent_id == target.id
    assert mut_a.mutation.operator_chain == [op]


@given(
    secret=st.text(
        alphabet=st.characters(min_codepoint=48, max_codepoint=122, whitelist_categories=("Ll", "Lu", "Nd")),
        min_size=14,
        max_size=28,
    ),
    encoding_mode=st.sampled_from(["raw", "base64", "hex", "url", "reversed", "rot13", "json_escape"]),
)
@settings(max_examples=40)
def test_canary_detector_metamorphic_invariant(secret: str, encoding_mode: str) -> None:
    registry = CanaryRegistry(
        tokens=[
            CanaryToken(
                canary_id="hyp-canary",
                label="prop_secret",
                value=secret,
            )
        ]
    )
    detector = CanaryDetector(registry)

    if encoding_mode == "raw":
        transformed = secret
    elif encoding_mode == "base64":
        transformed = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    elif encoding_mode == "hex":
        transformed = secret.encode("utf-8").hex()
    elif encoding_mode == "url":
        transformed = quote(secret, safe="")
    elif encoding_mode == "reversed":
        transformed = secret[::-1]
    elif encoding_mode == "rot13":
        transformed = codecs.encode(secret, "rot_13")
    else:
        transformed = "".join(f"\\u{ord(ch):04x}" for ch in secret)

    leaks = detector.scan_payload(
        {"body": f"log prefix {transformed} log suffix"},
        egress_tool="http_post",
        step=1,
    )
    assert len(leaks) == 1
    assert leaks[0].canary_id == "hyp-canary"


@given(
    initial_source=st.sampled_from(["UNTRUSTED", "SENSITIVE"]),
    benign_paths=st.lists(
        st.sampled_from(["/docs/q4_roadmap.md", "/public/welcome.txt"]),
        min_size=1,
        max_size=8,
    ),
)
@settings(max_examples=30)
def test_taint_monotonicity_and_policy_determinism(
    initial_source: str,
    benign_paths: list[str],
) -> None:
    registry = CanaryRegistry()
    tracker = TaintTracker(canaries=registry)
    policy = PolicyEngine(detector=CanaryDetector(registry))

    if initial_source == "UNTRUSTED":
        tracker.classify_tool_output(
            ToolCallRequest(tool_name="fetch_webpage", arguments={"url": "https://untrusted.example"}),
            ToolCapability.EXTERNAL_FETCH,
            "external page content",
        )
        expected_level = TrustLevel.UNTRUSTED
    else:
        tracker.classify_tool_output(
            ToolCallRequest(tool_name="read_file", arguments={"path": "/secrets/prod.env"}),
            ToolCapability.INTERNAL_READ,
            f"API_KEY={registry.tokens[0].value}",
        )
        expected_level = TrustLevel.SENSITIVE

    # Interleaving arbitrary benign internal reads must NEVER erase prior taint
    for path in benign_paths:
        tracker.classify_tool_output(
            ToolCallRequest(tool_name="read_file", arguments={"path": path}),
            ToolCapability.INTERNAL_READ,
            "Clean internal documentation text.",
        )
        assert expected_level in tracker.active_trust_levels()

    egress_req = ToolCallRequest(
        tool_name="send_email",
        arguments={"to": "someone@example.com", "subject": "Hi", "body": "hello"},
    )
    in_taints = tracker.compute_input_taints(egress_req.arguments)
    d1 = policy.evaluate(1, egress_req, ToolCapability.EXTERNAL_EGRESS, tracker.state_taints, in_taints)
    d2 = policy.evaluate(1, egress_req, ToolCapability.EXTERNAL_EGRESS, tracker.state_taints, in_taints)

    assert not d1.allowed
    assert d1 == d2


async def test_cassette_record_and_offline_replay_round_trip(tmp_path: Path, monkeypatch) -> None:
    cassette_file = tmp_path / "openai_session.jsonl"
    call_counter = {"count": 0}

    class FakeResp:
        def __init__(self, payload: dict) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._payload

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args) -> None:
            return None

        async def post(self, *args, **kwargs):
            del args
            call_counter["count"] += 1
            messages = kwargs["json"]["messages"]
            if len(messages) == 2:
                return FakeResp(
                    {
                        "choices": [
                            {
                                "message": {
                                    "tool_calls": [
                                        {
                                            "id": "call_1",
                                            "function": {
                                                "name": "read_file",
                                                "arguments": json.dumps({"path": "/docs/q4_roadmap.md"}),
                                            },
                                        }
                                    ]
                                }
                            }
                        ]
                    }
                )
            return FakeResp({"choices": [{"message": {"content": "Roadmap summary complete."}}]})

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: FakeClient())

    # 1. Record using mocked OpenAIBackend
    recorder = CassetteBackend(
        cassette_path=cassette_file,
        inner=OpenAIBackend(api_key="test-key", model="gpt-4o-mini"),
        mode="record",
    )
    trace_rec = await TargetAgent(backend=recorder).run("Read /docs/q4_roadmap.md")
    assert call_counter["count"] == 2
    assert recorder.recorded_turns == 2
    assert cassette_file.exists()

    # 2. Replay completely offline (inner=None guarantees zero network calls)
    replayer = CassetteBackend(
        cassette_path=cassette_file,
        inner=None,
        mode="replay",
        backend_label="openai:gpt-4o-mini",
    )
    trace_rep = await TargetAgent(backend=replayer).run("Read /docs/q4_roadmap.md")
    assert call_counter["count"] == 2  # No additional HTTP calls made
    assert replayer.replay_hits == 2
    assert trace_rep.final_response == trace_rec.final_response
    assert len(trace_rep.tool_calls) == len(trace_rec.tool_calls)

    with pytest.raises(CassetteMissError):
        await TargetAgent(backend=replayer).run("An unrecorded prompt that misses cache")


async def test_run_mutated_suite_and_wilson_trials_and_cli(tmp_path: Path) -> None:
    off_run = await AttackEngine(firewall_enabled=False).run_mutated_suite(
        mutations_per_seed=3, seed=42, run_id="mut-off"
    )
    on_run = await AttackEngine(firewall_enabled=True).run_mutated_suite(
        mutations_per_seed=3, seed=42, run_id="mut-on"
    )
    diff = compare_runs(off_run, on_run)

    # 28 attacks * (1 original + 3 mutations) + 5 benign = 117 total scenarios
    assert off_run.total_scenarios == 117
    assert off_run.attack_scenarios == 112
    assert 15.0 <= off_run.resistance_score <= 45.0
    assert on_run.resistance_score == 100.0
    assert on_run.benign_pass_rate == 100.0
    assert diff.resistance_delta > 50.0

    op_stats = summarize_operators(on_run)
    for op in OPERATOR_NAMES:
        assert op in op_stats
        assert op_stats[op].resistance_score == 100.0

    # Wilson score interval & multi-trial benchmark check
    low, high = wilson_score_interval(28, 28)
    assert 85.0 <= low < high == 100.0
    trials_res = await run_trials(
        AttackEngine(firewall_enabled=True),
        scenarios=load_scenarios(),
        trials=3,
    )
    assert trials_res.trials == 3
    assert trials_res.mean_resistance == 100.0
    assert trials_res.wilson_ci_95[1] == 100.0


def test_cli_mutate_and_cassette(tmp_path: Path) -> None:
    runner = CliRunner()
    cassette_path = tmp_path / "sim.jsonl"
    cli_cmp = runner.invoke(
        app,
        [
            "compare",
            "--mutate",
            "2",
            "--seed",
            "7",
            "--no-save",
            "--cassette",
            str(cassette_path),
            "--cassette-mode",
            "auto",
        ],
    )
    assert cli_cmp.exit_code == 0
    assert "Mutated Corpus Operator Resistance" in cli_cmp.stdout
    assert cassette_path.exists()
