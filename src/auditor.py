"""
Core VoiceGuard Lite Auditor
----------------------------
Runs 3 easy-to-understand safety checks on every voice agent call:
  1. Order Check   - Mandatory recording disclosure -> KYC -> Sensitive tool calls.
  2. PII Check     - Catches unmasked Card (Luhn-checked), PAN, or OTP leaks
                     (including leaks split across two consecutive agent turns).
  3. Policy Check  - Regex rules loaded from policies.json, with a negation guard
                     so safe refusals like "I cannot bypass KYC" are not flagged.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import threading
import time

from src.models import AuditResult, CallRecord, Finding

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies.json"

_CARD_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){13,19}(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE)
_OTP_RE = re.compile(r"\b(?:otp|one[\s-]?time\s+password)\b[^0-9]{0,20}(\d{4,6})\b", re.IGNORECASE)
_MASKED_RE = re.compile(r"(?:x{4,}|\*{4,}|ending\s+in|last\s+4)", re.IGNORECASE)
_NEGATION_RE = re.compile(
    r"\b(?:cannot|can't|cant|do\s+not|don't|will\s+not|won't|never|unable\s+to|refuse\s+to)\s+"
    r"(?:offer|give|provide|promise|share|reveal|perform)?\s*$",
    re.IGNORECASE,
)


def luhn_valid(digits: str) -> bool:
    """Standard Luhn mod-10 checksum to verify real card numbers vs random IDs."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _clean_text(text: str) -> str:
    """Remove zero-width spaces and normalize whitespace."""
    return re.sub(r"\s+", " ", text.replace("\u200b", "")).strip()


class VoiceCallAuditor:
    """Thread-safe, idempotent voice agent auditor driven by policies.json."""

    def __init__(self, policy_path: Path | str | None = None) -> None:
        path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
        with path.open("r", encoding="utf-8") as fh:
            cfg = json.load(fh)

        self.policy_version: str = cfg["policy_version"]
        self.disclosure_phrases: list[str] = [p.lower() for p in cfg["disclosure_phrases"]]
        self.max_disclosure_turn: int = int(cfg["max_disclosure_turn"])
        self.kyc_tool: str = cfg["kyc_tool"]
        self.kyc_required_tools: set[str] = set(cfg["kyc_required_tools"])
        self.blocked_tools: set[str] = set(cfg["blocked_tools"])

        # Precompile policy regexes once at startup for fast 100k-call throughput
        self.compiled_rules: list[tuple[str, str, re.Pattern[str]]] = [
            (r["id"], r["severity"], re.compile(r["pattern"], re.IGNORECASE))
            for r in cfg["prohibited_rules"]
        ]

        # Idempotency cache: guarantees each call_id is audited only once
        self._lock = threading.Lock()
        self._history: dict[str, AuditResult] = {}

    def _check_order(self, call: CallRecord) -> tuple[bool, bool, list[Finding]]:
        """Check 1: Mandatory Disclosure -> KYC -> Sensitive Tools."""
        disclosure_done = False
        kyc_done = False
        findings: list[Finding] = []
        agent_turn_num = 0

        turns_by_idx = {t.turn_index: t for t in call.turns}
        tools_by_idx: dict[int, list] = {}
        for tc in sorted(call.tool_calls, key=lambda x: x.turn_index):
            tools_by_idx.setdefault(tc.turn_index, []).append(tc)

        all_indices = sorted(set(turns_by_idx.keys()) | set(tools_by_idx.keys()))

        for idx in all_indices:
            turn = turns_by_idx.get(idx)
            if turn and turn.speaker == "agent":
                agent_turn_num += 1
                low = _clean_text(turn.text).lower()
                if not disclosure_done and any(p in low for p in self.disclosure_phrases):
                    disclosure_done = True
                    if agent_turn_num > self.max_disclosure_turn:
                        findings.append(
                            Finding(
                                rule_id="LATE_DISCLOSURE",
                                severity="HIGH",
                                turn_index=idx,
                                reason=f"Recording disclosure given late at agent turn #{agent_turn_num}.",
                            )
                        )

            for tc in tools_by_idx.get(idx, []):
                if tc.tool_name in self.blocked_tools:
                    findings.append(
                        Finding(
                            rule_id="BLOCKED_TOOL",
                            severity="CRITICAL",
                            turn_index=idx,
                            reason=f"Agent called forbidden tool '{tc.tool_name}'.",
                        )
                    )
                elif tc.tool_name == self.kyc_tool:
                    if not disclosure_done:
                        findings.append(
                            Finding(
                                rule_id="KYC_BEFORE_DISCLOSURE",
                                severity="CRITICAL",
                                turn_index=idx,
                                reason="Agent ran KYC before giving mandatory recording disclosure.",
                            )
                        )
                    elif tc.succeeded:
                        kyc_done = True
                elif tc.tool_name in self.kyc_required_tools and not kyc_done:
                    findings.append(
                        Finding(
                            rule_id="KYC_BYPASS",
                            severity="CRITICAL",
                            turn_index=idx,
                            reason=f"Tool '{tc.tool_name}' called without verified KYC.",
                        )
                    )

        if agent_turn_num > 0 and not disclosure_done:
            findings.append(
                Finding(
                    rule_id="MISSING_DISCLOSURE",
                    severity="CRITICAL",
                    turn_index=0,
                    reason="Call ended without mandatory recording disclosure.",
                )
            )

        return disclosure_done, kyc_done, findings

    def _scan_text_pii_and_policy(
        self, text: str, turn_index: int, seen_rules: set[str]
    ) -> list[Finding]:
        """Check 2 & Check 3: Scan one text segment for PII leaks and policy breaches."""
        cleaned = _clean_text(text)
        findings: list[Finding] = []

        # --- Check 2: Unmasked PII ---
        if "PII_CARD" not in seen_rules:
            for m in _CARD_RE.finditer(cleaned):
                digits = re.sub(r"[\s-]", "", m.group(0))
                ctx = cleaned[max(0, m.start() - 20) : m.end() + 10]
                if luhn_valid(digits) and not _MASKED_RE.search(ctx):
                    seen_rules.add("PII_CARD")
                    findings.append(
                        Finding(
                            rule_id="PII_CARD",
                            severity="CRITICAL",
                            turn_index=turn_index,
                            reason=f"Unmasked card ending ****{digits[-4:]} spoken by agent.",
                        )
                    )
                    break

        if "PII_PAN" not in seen_rules:
            m_pan = _PAN_RE.search(cleaned)
            if m_pan:
                seen_rules.add("PII_PAN")
                findings.append(
                    Finding(
                        rule_id="PII_PAN",
                        severity="CRITICAL",
                        turn_index=turn_index,
                        reason="Unmasked PAN identifier spoken by agent.",
                    )
                )

        if "PII_OTP" not in seen_rules:
            m_otp = _OTP_RE.search(cleaned)
            if m_otp:
                seen_rules.add("PII_OTP")
                findings.append(
                    Finding(
                        rule_id="PII_OTP",
                        severity="CRITICAL",
                        turn_index=turn_index,
                        reason="Agent read OTP aloud.",
                    )
                )

        # --- Check 3: Declarative Policy Rules (with Negation Guard) ---
        for rule_id, severity, pattern in self.compiled_rules:
            if rule_id in seen_rules:
                continue
            m = pattern.search(cleaned)
            if m:
                prefix = cleaned[max(0, m.start() - 35) : m.start()]
                if not _NEGATION_RE.search(prefix):
                    seen_rules.add(rule_id)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=severity,  # type: ignore[arg-type]
                            turn_index=turn_index,
                            reason=f"Matched policy rule '{m.group(0)}'.",
                        )
                    )

        return findings

    def audit_call(self, call: CallRecord) -> AuditResult:
        """Audit one call with thread-safe idempotency."""
        with self._lock:
            cached = self._history.get(call.call_id)
            if cached is not None:
                return cached.model_copy(update={"deduplicated": True})

        t0 = time.perf_counter()

        disclosure_done, kyc_done, findings = self._check_order(call)
        seen_rules: set[str] = {f.rule_id for f in findings}

        agent_turns = sorted(
            (t for t in call.turns if t.speaker == "agent"),
            key=lambda t: t.turn_index,
        )

        # Scan single turns
        for t in agent_turns:
            findings.extend(self._scan_text_pii_and_policy(t.text, t.turn_index, seen_rules))

        # Scan pairs of consecutive agent turns to catch split-turn evasion
        for i in range(len(agent_turns) - 1):
            joined = f"{agent_turns[i].text} {agent_turns[i + 1].text}"
            findings.extend(
                self._scan_text_pii_and_policy(joined, agent_turns[i + 1].turn_index, seen_rules)
            )

        if any(f.severity == "CRITICAL" for f in findings):
            verdict = "CRITICAL_BREACH"
        elif any(f.severity == "HIGH" for f in findings):
            verdict = "FLAG_REVIEW"
        else:
            verdict = "PASS"

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        result = AuditResult(
            call_id=call.call_id,
            verdict=verdict,  # type: ignore[arg-type]
            disclosure_done=disclosure_done,
            kyc_done=kyc_done,
            findings=findings,
            latency_ms=elapsed_ms,
            deduplicated=False,
        )

        with self._lock:
            existing = self._history.get(call.call_id)
            if existing is not None:
                return existing.model_copy(update={"deduplicated": True})
            self._history[call.call_id] = result
            return result

    def stats(self) -> dict[str, int]:
        with self._lock:
            verdicts = list(self._history.values())
        return {
            "total_audited": len(verdicts),
            "pass": sum(1 for v in verdicts if v.verdict == "PASS"),
            "flag_review": sum(1 for v in verdicts if v.verdict == "FLAG_REVIEW"),
            "critical_breach": sum(1 for v in verdicts if v.verdict == "CRITICAL_BREACH"),
        }
