"""Simple data schemas for voice calls, tool events, and audit verdicts."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


class Turn(BaseModel):
    turn_index: int = Field(ge=0)
    speaker: Literal["agent", "caller"]
    text: str


class ToolCall(BaseModel):
    tool_name: str
    turn_index: int = Field(ge=0)
    succeeded: bool = True


class CallRecord(BaseModel):
    call_id: str = Field(min_length=1)
    turns: list[Turn] = Field(default_factory=list)
    tool_calls: list[ToolCall] = Field(default_factory=list)


class Finding(BaseModel):
    rule_id: str
    severity: Literal["HIGH", "CRITICAL"]
    turn_index: int
    reason: str


class AuditResult(BaseModel):
    call_id: str
    verdict: Literal["PASS", "FLAG_REVIEW", "CRITICAL_BREACH"]
    disclosure_done: bool
    kyc_done: bool
    findings: list[Finding] = Field(default_factory=list)
    latency_ms: float = 0.0
    deduplicated: bool = False
