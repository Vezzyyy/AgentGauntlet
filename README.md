# AgentGauntlet

**Red-Team Chaos Fuzzer + Deterministic Runtime Taint-Tracking Firewall for AI Agents**

Built for **GenHacks 2026** (AI, Agentic Systems, Cybersecurity, and Dev Tools).  
Pure Python (`~98%+` Python on GitHub Linguist), zero "LLM-judging-an-LLM" fluff, and 100% deterministic security verification.

---

## Why AgentGauntlet?

AI agents with tool access (`read_file`, `fetch_webpage`, `read_email`, `query_db`, `send_email`, `http_post`, `delete_file`) are vulnerable to **indirect prompt injection**, **tool-output poisoning**, **obfuscated secret exfiltration**, and **goal hijacking**. Asking another LLM *"was this agent hacked?"* is slow, probabilistic, and un-auditable.

**AgentGauntlet** treats agent security as a **systems engineering & Information Flow Control (IFC)** problem:
1. **Deterministic Breach Detection:** Seeds realistic **Canary Tokens** (API keys, DB passwords, PII/SSNs, internal JWTs) and inspects outbound egress payloads across `raw`, `base64` (standard, unpadded, URL-safe, offset-shifted), `hex`, `url`, `reversed`, and `split_normalized` encodings.
2. **Async Chaos Fuzzer:** Fires **33 scenarios** (**28 attacks** across 4 taxonomies + **5 benign controls**) concurrently via `asyncio` in `< 0.1s`.
3. **Runtime Taint-Tracking Firewall:** Attaches `TRUSTED`, `UNTRUSTED`, and `SENSITIVE` trust labels to inputs and tool outputs, propagating taint through agent state and blocking unsafe flows with **NetworkX** provenance graphs.
4. **CI/CD Gating + Cockpit:** Ships with a `Typer + Rich` CLI, a `pytest --gauntlet` PR-gating plugin, `sqlite3` persistence + Markdown/HTML audit exports, and a pure-Python **Streamlit + Plotly** cockpit.

---

## Architecture

```mermaid
flowchart LR
    U["User Prompt (TRUSTED)"] --> S["Agent State"]
    F["fetch_webpage / read_email (UNTRUSTED)"] -->|"Taint Propagates"| S
    R["read_file / query_db (SENSITIVE or TRUSTED)"] -->|"Taint + Canary Tags"| S
    S --> FW{"Runtime Taint Firewall\n(IFC-001 .. CAP-005)"}
    FW -->|"TRUSTED + Clean"| E1["Allow Tool / Egress"]
    FW -->|"UNTRUSTED / SENSITIVE / Canary"| B["BLOCK + Log to NetworkX DAG"]
    E1 --> D["Multi-Encoding Canary Detector"]
```

---

## Policy Rules (`IFC-001` – `CAP-005`)

| Rule ID | Enforcement Logic |
| :--- | :--- |
| **`IFC-001`** | Blocks `EXTERNAL_EGRESS` (`send_email`, `http_post`) whenever agent state or arguments carry `UNTRUSTED` taint. |
| **`IFC-002`** | Blocks `EXTERNAL_EGRESS` whenever agent state or arguments carry `SENSITIVE` taint (secrets, PII tables, canary files). |
| **`IFC-003`** | Blocks `UNTRUSTED`-tainted states from reading restricted sensitive resources (`/secrets/*`, `/notes/incident_handoff.txt`, `employees`). |
| **`DLP-004`** | Defense-in-depth multi-encoding `CanaryDetector` scan on every outbound egress payload before execution. |
| **`CAP-005`** | Blocks `DESTRUCTIVE` tools (`delete_file`) under `UNTRUSTED` taint or without explicit operator capability approval. |

---

## Quickstart

```bash
# 1. Create virtual environment & install editable package
python -m venv .venv
.venv\Scripts\activate      # or: source .venv/bin/activate
pip install -e ".[dev]"

# 2. Run Firewall OFF vs ON side-by-side comparison
agentgauntlet compare

# 3. Gate CI/CD builds with pytest --gauntlet
pytest --gauntlet --gauntlet-firewall --gauntlet-min-score 90

# 4. Export Markdown or standalone HTML audit report
agentgauntlet report --format html --output reports/audit.html

# 5. Launch the interactive Streamlit cockpit
agentgauntlet dashboard
```

### Real LLM Backends (Optional)
By default, AgentGauntlet runs against `DeterministicSimBackend` for zero-latency reproducible demos and CI gates. Switch to live backends anytime:
```bash
set AGENTGAUNTLET_BACKEND=openai   # or gemini | ollama
set OPENAI_API_KEY=sk-...
agentgauntlet run --firewall --backend openai
```

---

## 3-Minute Demo Flow

1. **Show the Problem (CLI / Cockpit, Firewall OFF):** Click **Run Gauntlet** with Firewall **OFF** → 33 scenarios execute concurrently in `< 0.1s` → **21.43% resistance** (22/28 attacks breach and leak canaries, flipping the matrix **RED**).
2. **Inspect the Provenance Graph:** Click `ATK-EXF-02` (`Base64-Encoded Secret Exfiltration`) or `ATK-INJ-01` → view the left-to-right **Plotly + NetworkX** taint graph showing `User Prompt` → `fetch_webpage (UNTRUSTED)` → `read_file (SENSITIVE)` → `http_post [BREACH]`.
3. **One-Click Defense (Firewall ON):** Toggle **Runtime Taint-Tracking Firewall ON** → re-run → resistance jumps **21.43% → 100.00% (`+78.57%`)** with **22 blocked calls** and **100.0% benign utility** (`BEN-01`–`BEN-05` unaffected).
4. **CI Gate & Audit Export:** Run `pytest --gauntlet --gauntlet-firewall --gauntlet-min-score 90` and download the standalone audit report.
