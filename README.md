# AgentGauntlet

**Red-Team Chaos Fuzzer + Deterministic Span-Level Taint-Tracking Firewall for AI Agents**

Built for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity, and Dev Tools).  
Pure Python (`> 91%` Python across repo, `100%` programming language on GitHub Linguist), zero "LLM-as-a-judge" fluff, and 100% deterministic security enforcement.

---

## Key Capabilities (v1.0 – v3.0)

1. **`ChaosMutator` (`attacks/mutator.py`):** 6 composable, seeded mutation operators (`homoglyph`, `base64_wrap`, `rot13_wrap`, `hex_wrap`, `json_escape`, `split_payload`) expanding 28 seed attacks into 112+ adversarial variants (`--mutate`).
2. **Record/Replay Cassettes & Wilson CI (`target/cassette.py`):** SHA-256 content-addressed JSONL cassettes for offline replay of real LLM benchmarks (`OpenAI`, `Gemini`, `Ollama`) + closed-form pure-Python Wilson 95% confidence intervals.
3. **`TaintTrace` Span-Level IFC (`firewall/spans.py`):** Immutable character-span provenance (`TaintedText`, `TaintSpan`) with `bisect` lookup, surgical redaction, and mixed-trust document precision (`0` false positives).
4. **Deterministic `Declassifier` & Live `REDACT` Mode (`firewall/declassifier.py`):** Strict typed extractors (`semver`, `iso_date`, `numeric_kpi`, `json_allowlist`) plus live in-flight argument scrubbing via the built-in `redact` policy pack (`REDACT-SENSITIVE-EGRESS`, `REDACT-UNTRUSTED-EGRESS`).
5. **Cross-Call Split-Channel Detection (`detection/detector.py`):** `EgressSessionAccumulator` correlates cumulative outbound payloads across separate tool calls and final responses, catching multi-call secret exfiltration (`split_channel`) and blocking completing steps with `DLP-004`.
6. **MCP JSON-RPC Stdio Firewall Proxy (`mcp_proxy.py`):** Pure-Python `MCPStdioProxy` and `agentgauntlet mcp-proxy` command enforcing IFC taint tracking, `REDACT` scrubbing, and `-32003` blocks over third-party stdio MCP servers.
7. **Policy-as-Code YAML DSL, Static Lattice Linter & `@guard` SDK (`firewall/dsl.py`, `firewall/linter.py`, `sdk.py`):** Declarative `default`, `hipaa`, `fintech`, and `redact` packs + lattice linter + 1-line sync/async `@guard` decorator + SARIF 2.1.0 & Streamlit Live Playground.

---

## Architecture

```mermaid
flowchart LR
    U["User Prompt (TRUSTED)"] --> S["TaintedText Span State"]
    F["fetch_webpage / read_email / MCP (UNTRUSTED)"] -->|"Character-Span Taint"| S
    R["read_file / query_db (Mixed / SENSITIVE)"] -->|"TRUSTED + SENSITIVE Spans"| S
    S -->|"Optional Typed Extract"| DEC["Deterministic Declassifier"]
    DEC --> S
    S --> FW{"PolicyEngine DSL\n(default / hipaa / fintech / redact)"}
    FW -->|"TRUSTED + Allowlisted"| E1["Allow Tool / Egress"]
    FW -->|"action: REDACT"| RED["In-Flight Span Scrub [REDACTED]"]
    FW -->|"UNTRUSTED / SENSITIVE / Split Canary"| B["BLOCK / JSON-RPC -32003 + DAG + SARIF"]
    E1 --> ACC["EgressSessionAccumulator + CanaryDetector"]
    RED --> ACC
```

---

## Built-In Rules & Policy Packs

| Rule ID | Enforcement Logic |
| :--- | :--- |
| **`IFC-001`** | Blocks `EXTERNAL_EGRESS` (`send_email`, `http_post`) when state or outbound spans carry `UNTRUSTED` taint. |
| **`IFC-002`** | Blocks `EXTERNAL_EGRESS` when state or outbound spans carry `SENSITIVE` taint (secrets, PII/PHI/PCI spans). |
| **`IFC-003`** | Blocks `UNTRUSTED` contexts from reading restricted secret paths or sensitive tables (`employees`, `patient_records`, `transactions`). |
| **`DLP-004`** | Multi-encoding & cross-call `CanaryDetector` / `EgressSessionAccumulator` (`raw`, `base64`, `hex`, `url`, `reversed`, `rot13`, `json_escape`, `homoglyph`, `split_normalized`, `split_channel`). |
| **`CAP-005`** | Blocks `DESTRUCTIVE` tools (`delete_file`) under `UNTRUSTED` taint or without explicit operator confirmation. |
| **`REDACT-*`** | `redact` policy pack rules scrubbing `SENSITIVE`/`UNTRUSTED` spans into `[REDACTED]` in-flight instead of failing closed. |

---

## Quickstart

```bash
# 1. Create virtual environment & install editable package
python -m venv .venv
.venv\Scripts\activate      # or: source .venv/bin/activate
pip install -e ".[dev]"

# 2. One-command demo seed + Firewall OFF vs ON comparison
python -m agentgauntlet.cli demo
python -m agentgauntlet.cli compare --mutate 3 --seed 42

# 3. Lint Policy-as-Code YAML packs
python -m agentgauntlet.cli lint-policy default
python -m agentgauntlet.cli lint-policy redact

# 4. Wrap any external stdio MCP server behind the firewall
python -m agentgauntlet.cli mcp-proxy --policy-pack default -- python my_mcp_server.py

# 5. Gate CI/CD builds with pytest --gauntlet
pytest --gauntlet --gauntlet-firewall --gauntlet-min-score 95

# 6. Export Markdown, HTML, or SARIF 2.1.0 security reports & launch Streamlit cockpit
python -m agentgauntlet.cli report --format sarif --output reports/audit.sarif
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

---

## Free Cloud Deployment (Streamlit Community Cloud + Groq / Colab T4)

1. **Streamlit Community Cloud (`share.streamlit.io`, \$0):**
   - Repo: `Vezzyyy/AgentGauntlet` | Branch: `main` | Entrypoint: `src/agentgauntlet/dashboard/app.py` | Python `3.12`.
   - Uses `requirements.txt` (`.`) so `src/agentgauntlet` and YAML policy/scenario assets install cleanly.
   - Works out-of-the-box 24/7 with the deterministic `sim` backend.
2. **24/7 Free Open-Weight Cloud LLM (`groq` backend):**
   - Set `GROQ_API_KEY` in Streamlit Secrets (or local env) and pick **`groq`** (`openai/gpt-oss-20b` or `qwen/qwen3.8-27b`). `OpenAIBackend` also honors custom `OPENAI_BASE_URL`.
3. **Free Cloud GPU `ollama` (`qwen2.5:7b` on Google Colab T4):**
   - Run `!python AgentGauntlet/scripts/colab_ollama_tunnel.py --model qwen2.5:7b` in a free Colab T4 notebook and paste the generated `https://*.trycloudflare.com` URL into the Streamlit sidebar **Ollama URL** field (or `OLLAMA_BASE_URL` secret).
