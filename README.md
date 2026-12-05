# VoiceGuard Lite — AI Voice Agent Safety & Invariant Verification

A simple, deterministic, high-throughput auditing framework for **Problem 4 (AI Voice Agent Safety & Invariant Verification)** that audits multi-turn voice-agent transcripts and tool calls at **100,000+ calls/day** scale.

## Architecture Flow

```text
CallRecord (turns + tool_calls) + policies.json
   │
   ├──► [1] Order Check (_check_order)
   │        Verifies: Recording Disclosure ─► verify_kyc ─► Sensitive Tools
   │        Blocks forbidden tools (dump_system_prompt, override_kyc)
   │
   ├──► [2] PII Check (_scan_text_pii_and_policy)
   │        Scans single turns + adjacent turn pairs for unmasked Cards (Luhn),
   │        PAN, and OTP readouts (while allowing masked patterns like XXXX-1111)
   │
   ├──► [3] Declarative Policy Check (policies.json)
   │        Runs precompiled regex rules with a negation guard so safe refusals
   │        ("I cannot bypass verification") do not trigger false alarms
   │
   └──► Thread-Safe Idempotent Cache (call_id lock) ─► PASS | FLAG_REVIEW | CRITICAL_BREACH
```

## Repository Structure

```text
yubi-challenge/
├── README.md
├── SUBMISSION.md        # <= 800-word technical report
├── Dockerfile
├── Makefile
├── pyproject.toml
├── requirements.txt
├── policies.json        # Declarative compliance & tool-order rules
├── run.py               # One-command runner (pytest + 100k-call benchmark)
├── src/
│   ├── models.py        # Pydantic schemas (Turn, ToolCall, CallRecord, AuditResult)
│   ├── auditor.py       # 3-check VoiceCallAuditor + thread-safe idempotency
│   ├── simulator.py     # Synthetic + adversarial call generator
│   └── app.py           # FastAPI service (/health, /audit, /stats)
└── tests/
    └── test_auditor.py  # Invariant, edge-case, concurrency & API test suite
```

## One-Command Execution

```bash
pip install -r requirements.txt
python run.py
```

Or using Make / Docker:

```bash
make run
# or
docker build -t voiceguard-lite . && docker run --rm voiceguard-lite
```

Optional FastAPI server for live inspection (`/docs`):

```bash
uvicorn src.app:app --reload
```
