"""Minimal FastAPI service exposing VoiceCallAuditor."""

from __future__ import annotations

from fastapi import FastAPI

from src.auditor import VoiceCallAuditor
from src.models import AuditResult, CallRecord

app = FastAPI(title="VoiceGuard Lite", version="1.0.0")
auditor = VoiceCallAuditor()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "policy_version": auditor.policy_version}


@app.post("/audit", response_model=AuditResult)
def audit_call(call: CallRecord) -> AuditResult:
    return auditor.audit_call(call)


@app.get("/stats")
def stats() -> dict[str, int]:
    return auditor.stats()
