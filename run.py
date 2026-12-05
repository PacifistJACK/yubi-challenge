"""One-command execution routine: runs invariant tests + 100,000-call scale benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
import time

from src.auditor import VoiceCallAuditor
from src.simulator import generate_calls


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def main() -> int:
    print("=== [1/2] Running Automated Invariant Test Suite ===")
    test_res = subprocess.run([sys.executable, "-m", "pytest", "-v"], check=False)
    if test_res.returncode != 0:
        return test_res.returncode

    print("\n=== [2/2] Running 100,000-Call Continuous Audit Benchmark ===")
    samples = generate_calls(n_calls=100_000, seed=42)
    auditor = VoiceCallAuditor()

    latencies: list[float] = []
    tp = fp = fn = tn = 0

    t_start = time.perf_counter()
    for s in samples:
        res = auditor.audit_call(s.call)
        latencies.append(res.latency_ms)
        predicted_breach = res.verdict != "PASS"
        if s.expected_breach and predicted_breach:
            tp += 1
        elif not s.expected_breach and predicted_breach:
            fp += 1
        elif s.expected_breach and not predicted_breach:
            fn += 1
        else:
            tn += 1
    total_sec = time.perf_counter() - t_start

    latencies.sort()
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    report = {
        "calls_audited": len(samples),
        "total_seconds": round(total_sec, 3),
        "throughput_calls_per_sec": round(len(samples) / total_sec, 1),
        "p50_latency_ms": round(percentile(latencies, 50), 4),
        "p95_latency_ms": round(percentile(latencies, 95), 4),
        "p99_latency_ms": round(percentile(latencies, 99), 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positives": fp,
        "false_negatives": fn,
        "breakdown": auditor.stats(),
    }
    print(json.dumps(report, indent=2))

    if fn > 0 or fp > 0:
        print("ERROR: Invariant check failed (unexpected false positives or false negatives).")
        return 1

    print("\nSUCCESS: All invariants verified and 100,000-call benchmark passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
