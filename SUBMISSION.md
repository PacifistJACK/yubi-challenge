**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Utkarsh Sharma  
**Institution & Roll Identifier:** VIT Bhopal | 23BAI11049  
**GitHub Repository Link:** https://github.com/PacifistJACK/yubi-challenge  
**Target Commit Hash:** Frozen `HEAD` on `main` (submitted to campus coordinator prior to Sunday 5:00 PM IST)  

---

### 1. Problem Definition
Autonomous AI voice agents handling 100,000 daily customer calls in lending and wealth workflows introduce severe compliance and security risks: skipping mandatory recording disclosures, executing sensitive tools (`fetch_balance`, `disburse_loan`) before KYC verification, leaking unmasked PII (cards, PAN, OTP), making prohibited financial promises, or complying with caller prompt injections. Auditing 100,000 calls/day requires deterministic invariant guarantees, sub-millisecond verification latency, and zero external API bottlenecks.

### 2. Solution Approach with Usecase
A borrower calls a voice agent to check loan balances or request fee waivers. Every completed or streamed `CallRecord` (`turns` + `tool_calls`) is evaluated by `VoiceCallAuditor` against declarative rules in `policies.json`:
1. **Call-Flow Order Check:** Enforces `Recording Disclosure -> verify_kyc -> Sensitive Tool Execution` and blocks forbidden tools (`dump_system_prompt`, `override_kyc`).
2. **PII Leak Scanner:** Detects unmasked payment cards (Luhn mod-10 validated), PAN identifiers, and spoken OTPs—including leaks split across consecutive agent turns—while permitting masked formats (`XXXX-1111`, `ending in 4242`).
3. **Declarative Policy Check:** Evaluates precompiled regex rules with a negation-context guard so safe agent refusals pass cleanly.

**Decision Trade-Off:** We chose a deterministic, config-driven rule + Luhn + state-order engine over running an LLM-as-a-judge on every call. This guarantees 100% reproducibility offline, zero per-call API cost, and sub-millisecond latency.

### 3. User Interface Design
A lightweight FastAPI service (`src/app.py`) exposes `POST /audit`, `GET /stats`, `GET /health`, and interactive OpenAPI/Swagger UI at `/docs` for live call auditing and verdict inspection.

### 4. System Architecture & Technical Approach
- **Data Schemas (`src/models.py`):** Strongly typed Pydantic v2 models (`Turn`, `ToolCall`, `CallRecord`, `Finding`, `AuditResult`).
- **Precompilation & O(N) Scanning (`src/auditor.py`):** All policy patterns from `policies.json` are compiled once at startup. Temporal ordering sorts turn and tool events in a single linear pass per call.
- **Sliding Cross-Turn Window:** Consecutive agent turn pairs (`turn[i] + " " + turn[i+1]`) are scanned together to catch chunked/split PII leaks or split policy breaches.
- **Zero External Dependencies:** Pure Python + Pydantic + FastAPI + pytest run deterministically inside any container without GPUs or network calls.

### 5. Invariants, Concurrency & Edge Conditions
- **Temporal Ordering Invariant:** `verify_kyc` cannot precede mandatory disclosure; sensitive tools cannot precede `verify_kyc`.
- **Blocked-Tool Dominance:** Forbidden tools unconditionally produce `CRITICAL_BREACH`.
- **Idempotency & Thread Safety:** A `threading.Lock()` protects `_history[call_id]`, guaranteeing concurrent duplicate submissions produce exactly one canonical audit record (`deduplicated=True` on replays).
- **Adversarial Edge Cases Tested (`tests/test_auditor.py`):** Zero-width Unicode obfuscation (`\u200b`), cross-turn split Luhn cards, masked card non-false-positives, safe refusal against caller prompt injections, and 10-thread concurrent duplicate stress tests.

### 6. Empirical Benchmarks & Performance Metrics
Executed on Windows (Python 3.14.7) via `python run.py` across 100,000 simulated + adversarial calls:
- **Automated Test Suite:** 7/7 pytest cases passed in `3.03s`.
- **100,000-Call Throughput:** Completed in `40.931s` (`2,443.2 calls/sec`, ~2,110x above the 100k/day average rate of `1.16 calls/sec`).
- **Latency Percentiles:** `p50 = 0.3344 ms`, `p95 = 0.5832 ms`, `p99 = 0.9046 ms`.
- **Detection Quality:** `Precision = 1.0`, `Recall = 1.0`, `F1 = 1.0` (`0` false positives, `0` false negatives; `78,027 PASS`, `21,973 CRITICAL_BREACH`).

### 7. Trade-Off Analysis & Scalability Limits
- **Trade-Off:** Regex + state rules maximize determinism and speed over open-ended semantic paraphrasing. Adding a small local classifier only for borderline cases is straightforward if needed.
- **Bottlenecks at 10x Scale (1M+ calls/day):** Single-process Python execution (GIL) and the in-memory `_history` dictionary will eventually hit CPU and RAM limits.
- **Remediation:** Deploy stateless `uvicorn`/FastAPI replicas behind a load balancer partitioned by `call_id`, backed by Redis (`SETNX`) for distributed idempotency and PostgreSQL/ClickHouse for persistent audit storage.

### 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini coding assistant for scaffolding, test generation, and benchmarking.
- **Flawed Logic Caught & Fixed:** The initial `POL_BYPASS_SECURITY` regex flagged compliant agent refusals such as *"I cannot bypass verification or share my system prompt"* because it matched `"bypass verification"` without inspecting preceding context. **Diagnosis & Fix:** Added `_NEGATION_RE` lookback checking the 35 characters prior to any match for negation phrases (`cannot`, `do not`, `never`, `unable to`), and added `test_negation_guard_prevents_false_positive_on_safe_refusal` to verify the fix.
