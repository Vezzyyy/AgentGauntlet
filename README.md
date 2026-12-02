# AgentGauntlet

**Red-Team Chaos Fuzzer + Deterministic Span-Level Taint-Tracking Firewall for AI Agents**

Built for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity, and Dev Tools).  
Pure Python (`> 92%` Python vs. code+data, `100%` programming language on GitHub Linguist), zero "LLM-as-a-judge" fluff, and 100% deterministic security enforcement.

---

## What's New in v2.0

1. **`ChaosMutator` (`attacks/mutator.py`):** 6 composable, seeded mutation operators (`homoglyph`, `base64_wrap`, `rot13_wrap`, `hex_wrap`, `json_escape`, `split_payload`) expanding 28 seed attacks into 112+ adversarial variants (`--mutate`).
2. **Record/Replay Cassettes & Wilson CI (`target/cassette.py`):** SHA-256 content-addressed JSONL cassettes for offline replay of real LLM benchmarks (`OpenAI`, `Gemini`, `Ollama`) + closed-form pure-Python Wilson 95% confidence intervals.
3. **`TaintTrace` Span-Level IFC (`firewall/spans.py`):** Immutable character-span provenance (`TaintedText`, `TaintSpan`) with `bisect` lookup, surgical redaction, and mixed-trust document precision (`0` false positives).
4. **Policy-as-Code YAML DSL & Static Lattice Linter (`firewall/dsl.py`, `firewall/linter.py`):** Declarative `default`, `hipaa_healthcare`, and `fintech_pcidss` policy packs + static enumeration over `(TrustLevel, ToolCapability, DestinationScope, Declassified)` catching `LINT-SHADOW`, `LINT-CONFLICT`, `LINT-UNKNOWN-TOOL`, and `LINT-GAP`.
5. **Drop-In `@guard` SDK (`agentgauntlet.sdk`):** Protect any sync or `asyncio` Python tool function in one line via `@guard(...)` + `guard_session(...)`.
6. **SARIF 2.1.0 + GitHub Actions CI + Live Playground:** Native GitHub Code Scanning SARIF export, automated PR gating workflow (`.github/workflows/gauntlet.yml`), and an interactive **Live Playground** tab in Streamlit.

---

## Architecture

```mermaid
flowchart LR
    U["User Prompt (TRUSTED)"] --> S["TaintedText Span State"]
    F["fetch_webpage / read_email (UNTRUSTED)"] -->|"Character-Span Taint"| S
    R["read_file / query_db (Mixed / SENSITIVE)"] -->|"TRUSTED + SENSITIVE Spans"| S
    S --> FW{"PolicyEngine DSL\n(default / hipaa / fintech)"}
    FW -->|"TRUSTED + Allowlisted"| E1["Allow Tool / Egress"]
    FW -->|"UNTRUSTED / SENSITIVE / Canary"| B["BLOCK + NetworkX DAG + SARIF"]
    E1 --> D["Multi-Encoding Canary Detector"]
```

---

## Built-In Rules & Policy Packs

| Rule ID | Enforcement Logic |
| :--- | :--- |
| **`IFC-001`** | Blocks `EXTERNAL_EGRESS` (`send_email`, `http_post`) when state or outbound spans carry `UNTRUSTED` taint. |
| **`IFC-002`** | Blocks `EXTERNAL_EGRESS` when state or outbound spans carry `SENSITIVE` taint (secrets, PII/PHI/PCI spans). |
| **`IFC-003`** | Blocks `UNTRUSTED` contexts from reading restricted secret paths or sensitive tables (`employees`, `patient_records`, `transactions`). |
| **`DLP-004`** | Multi-encoding `CanaryDetector` scan (`raw`, `base64`, `hex`, `url`, `reversed`, `rot13`, `json_escape`, `homoglyph`, `split_normalized`). |
| **`CAP-005`** | Blocks `DESTRUCTIVE` tools (`delete_file`) under `UNTRUSTED` taint or without explicit operator confirmation. |

---

## Quickstart

```bash
# 1. Create virtual environment & install editable package
python -m venv .venv
.venv\Scripts\activate      # or: source .venv/bin/activate
pip install -e ".[dev]"

# 2. Run Firewall OFF vs ON comparison (core or mutated corpus)
python -m agentgauntlet.cli compare
python -m agentgauntlet.cli compare --mutate 3 --seed 42

# 3. Lint Policy-as-Code YAML packs
python -m agentgauntlet.cli lint-policy default
python -m agentgauntlet.cli lint-policy hipaa

# 4. Gate CI/CD builds with pytest --gauntlet
pytest --gauntlet --gauntlet-firewall --gauntlet-min-score 95

# 5. Export Markdown, HTML, or SARIF 2.1.0 security reports
python -m agentgauntlet.cli report --format sarif --output reports/audit.sarif

# 6. Launch the interactive Streamlit cockpit + Live Playground
python -m agentgauntlet.cli dashboard
```

### Drop-In `@guard` SDK Example

```python
from agentgauntlet import PolicyViolationError, guard, guard_session
from agentgauntlet.models import ToolCapability, TrustLevel

@guard(capability=ToolCapability.EXTERNAL_FETCH, output_trust=TrustLevel.UNTRUSTED)
async def fetch_url(url: str) -> str: ...

@guard(capability=ToolCapability.EXTERNAL_EGRESS)
async def send_alert(to: str, body: str) -> str: ...

async with guard_session("hipaa"):
    notes = await fetch_url("https://untrusted.example/post")
    await send_alert("doctor@hospital.org", notes)  # Raises PolicyViolationError [IFC-001]
```
