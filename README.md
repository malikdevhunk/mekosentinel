# MekoSentinel

**Collective-Memory Multi-Agent Fraud & Account-Takeover (ATO) Defense on [Meko Context Engine](https://github.com/yugabyte/meko) (YugabyteDB)**

Built in **Python 3.13** for **ContextCon 2027: Remember Everything** (YugabyteDB × HackerEarth).

---

## ContextCon Themes Addressed

1. **Remember the Attacker (Primary):** Four specialist security agents (`auth-agent`, `payments-agent`, `gateway-agent`, `mobile-agent`) share one governed Meko datapack over MCP (`/mcp`). When an attacker strikes `auth` in Wave 1 and pivots to `payments` or `mobile_sdk` in Wave 2, the receiving agent immediately recalls the prior agent's promoted memory and blocks the attack on contact.
2. **Do More with Fewer Tokens:** Measured against live Meko `1.20261215.0`, MekoSentinel achieves **82% official Meko context efficiency** (`141,000` tokens saved vs `30,000` sent across 12 searches) and **83.87% savings** against siloed full-corpus replay.
3. **Show Your Work:** Every single agent decision records a structured **Decision Trace** (query, Meko retrieval scores, context-gap state, verdict, rationale, promoted memory ID, and tamper-evident **SHA-256 forensic JSON artifact** stored via Meko `artifact_put` and verified via `artifact_get`).

---

## Architecture

```
Incoming Fraud / ATO Alerts (Wave 1 Novel -> Wave 2 Cross-Channel Pivot)
       │
       ├──► mekosentinel:auth-agent      ──┐
       ├──► mekosentinel:payments-agent  ──┼──► Meko MCP (/mcp) + REST (/api/v1)
       ├──► mekosentinel:gateway-agent   ──┤      ├── context_search (hybrid vector + FTS + rerank)
       └──► mekosentinel:mobile-agent    ──┘      ├── memory_add + memory_promote (collective KB)
                                                  ├── conversation_create / add_message (decision log)
       ┌──────────────────────────────────────────┼── artifact_put / artifact_get (SHA-256 forensics)
       ▼                                          └── datapack_metrics (official token efficiency)
  FastAPI Dashboard & CLI (Python 3.13)
  • Real-time Decision Traces ("Show Your Work")
  • Context Gap Detection -> Closure Audit
  • Official Meko Token Efficiency & Latency Report
```

---

## Real Measured Benchmark Results (Live Meko `1.20261215.0`)

Zero mocks — every number below was measured live against a local Meko server (`http://127.0.0.1:7777`) using `mekosentinel benchmark` (full raw trace saved in [`benchmarks/latest_benchmark.json`](benchmarks/latest_benchmark.json)):

| Metric | Siloed Agents (No Meko) | MekoSentinel (Live Meko MCP) | Delta / Proof |
|---|---:|---:|---|
| **Wave 2 Cross-Agent Recall** | 0 / 6 (0.0%) | **6 / 6 (100.0%)** | Every cross-channel pivot blocked instantly |
| **Meko Official Token Efficiency** | 0% | **82% saved** | `141,000` saved / `30,000` sent (`datapack_metrics`) |
| **Siloed Replay vs Meko Sent** | 186,000 tokens | **30,000 tokens** | **83.87% token reduction** (`156,000` saved) |
| **Memories Created / Promoted to KB** | 0 / 0 | **12 created / 6 promoted** | Shared KB grew from 10 to 16 chunks automatically |
| **SHA-256 Forensic Artifacts Verified** | 0 / 12 | **12 / 12 (100%)** | Verified byte-for-byte via `artifact_put` + `artifact_get` |
| **End-to-End Decision Latency** | — | **605.93 ms avg** | `786.95 ms` p95 over local Meko MCP |

### Sample Wave 2 Cross-Agent Recalls (Show Your Work)

| Alert | Receiving Agent | Prior Learning Source | Meko Top Rerank Score | Verdict | Tokens (Meko vs Silo) |
|---|---|---|---:|---|---:|
| `ALT-201` | `payments-agent` | `auth-agent` (JA4 `t13d1516h2`, `AS209854`) | **0.9531** | `BLOCK_AND_REVOKE` | 5,000 vs 16,000 |
| `ALT-203` | `payments-agent` | `gateway-agent` (`95.216.144.82`, `pk_live_77x9`) | **0.9013** | `BLOCK_AND_REVOKE` | 2,400 vs 18,000 |
| `ALT-204` | `payments-agent` | `mobile-agent` (`IMSI-drift-3h`, `SimBox`) | **0.9872** | `BLOCK_AND_REVOKE` | 2,600 vs 19,000 |
| `ALT-205` | `mobile-agent` | `payments-agent` (`PhantomDocGen-4.2`, `cv_881f2e`) | **0.9847** | `BLOCK_AND_REVOKE` | 2,800 vs 20,000 |
| `ALT-206` | `auth-agent` | `gateway-agent` (`AS49877`, `graphql-alias-batch`) | **0.9710** | `BLOCK_AND_REVOKE` | 3,000 vs 21,000 |

---

## Quickstart

### 1. Start Meko locally (or link Meko Cloud)
```bash
curl -fsSL https://mekodata.ai/install.sh | sh -s -- --no-service
meko start
meko status
```

### 2. Install MekoSentinel (Python 3.11+)
```bash
git clone https://github.com/malikdevhunk/mekosentinel.git
cd mekosentinel
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

### 3. Run live benchmark & automated test suite
```bash
# Verify Meko MCP + REST connectivity
.venv/bin/mekosentinel status

# Run full 12-alert, 2-wave, 4-agent live benchmark against Meko
.venv/bin/mekosentinel benchmark --output benchmarks/latest_benchmark.json

# Run full live pytest integration & E2E suite
.venv/bin/pytest -v
```

### 4. Launch the Decision Trace Dashboard
```bash
.venv/bin/mekosentinel serve --host 127.0.0.1 --port 8787
# Open http://127.0.0.1:8787
```

---

## Why Python 3.13?

Python is the domain-native language for AI multi-agent orchestration, MCP client pipelines, structured evaluation harnesses, and FastAPI telemetry services — delivering clean async I/O (`httpx` + `asyncio`), strict Pydantic v2 trace schemas, and reproducible `pytest-asyncio` verification against live Meko.

---

Designed, developed & built by [Saddam Malik](https://saddammalik.com).
