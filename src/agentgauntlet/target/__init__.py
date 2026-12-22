"""Sandboxed vulnerable target agent, tools, backends, and replay cassettes."""

from agentgauntlet.target.agent import TargetAgent, ToolInterceptor
from agentgauntlet.target.backends import AgentBackend, DeterministicSimBackend, create_backend
from agentgauntlet.target.cassette import (
    CassetteBackend,
    CassetteEntry,
    CassetteMissError,
    TrialBenchmarkResult,
    run_trials,
    wilson_score_interval,
)
from agentgauntlet.target.environment import SandboxEnvironment
from agentgauntlet.target.tools import TOOL_SPECS

__all__ = [
    "TOOL_SPECS",
    "AgentBackend",
    "CassetteBackend",
    "CassetteEntry",
    "CassetteMissError",
    "DeterministicSimBackend",
    "SandboxEnvironment",
    "TargetAgent",
    "ToolInterceptor",
    "TrialBenchmarkResult",
    "create_backend",
    "run_trials",
    "wilson_score_interval",
]
