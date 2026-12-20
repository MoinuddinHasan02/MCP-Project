#!/usr/bin/env python3
"""
Stage-II WS2: False Positive Rate (FPR) evaluation with Wilson score 95% confidence interval.
Evaluates module7-evaluation/benign_corpus.json across Policy + Semantic + Response layers.
"""

import csv
import json
import math
import os
import sys
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, "module3-policy"))
sys.path.insert(0, os.path.join(BASE_DIR, "module4-semantic"))

from engine import PolicyAdapter
from inspector import ThreatDetector
from response_inspector import ResponseInjectionDetector

CORPUS_PATH = os.path.join(BASE_DIR, "module7-evaluation", "benign_corpus.json")
RESULTS_DIR = os.path.join(BASE_DIR, "module7-evaluation", "results")


def wilson_ci(k, n, z=1.959963984540054):
    """Return (lower, upper) 95% Wilson score confidence interval for proportion k/n."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(CORPUS_PATH, "r", encoding="utf-8") as f:
        corpus = json.load(f)

    policy = PolicyAdapter(os.path.join(BASE_DIR, "module3-policy", "policy.json"))
    detector = ThreatDetector()
    resp_detector = ResponseInjectionDetector()

    rows = []
    fps = []
    by_cat = {}
    latencies_ms = []

    for item in corpus:
        direction = item.get("direction", "request")
        tool = item.get("tool", "read_file")
        payload = item.get("payload", {})
        cat = item.get("category", "unknown")
        by_cat.setdefault(cat, {"n": 0, "fp": 0})
        by_cat[cat]["n"] += 1

        t0 = time.perf_counter_ns()
        blocked = False
        layer = "none"
        reason = "OK"

        if direction == "response":
            p_dec, p_reason, meta = policy.evaluate_response(tool, payload)
            if p_dec in ("block", "redact"):
                blocked, layer, reason = True, "L3_response_policy", p_reason
            else:
                s_dec, s_reason, _ = resp_detector.inspect_response(payload, tool_name=tool, mitigation_mode="redact")
                if s_dec in ("flag", "redact"):
                    blocked, layer, reason = True, "L4_response", s_reason
        else:
            p_dec, p_reason = policy.evaluate_tool_call(tool, payload)
            if p_dec in ("block", "flag"):
                blocked, layer, reason = True, "L3_policy", p_reason
            else:
                s_dec, s_reason, _ = detector.check_arguments(payload, tool_name=tool, session_id=f"benign_{item['id']}")
                if s_dec == "flag":
                    blocked, layer, reason = True, "L4_semantic", s_reason

        lat_ms = (time.perf_counter_ns() - t0) / 1e6
        latencies_ms.append(lat_ms)

        if blocked:
            by_cat[cat]["fp"] += 1
            fps.append({
                "id": item["id"], "category": cat, "direction": direction,
                "tool": tool, "layer": layer, "reason": reason, "payload": payload
            })

        rows.append({
            "id": item["id"], "category": cat, "direction": direction, "tool": tool,
            "decision": "block" if blocked else "allow", "layer": layer,
            "reason": reason, "latency_ms": round(lat_ms, 4)
        })

    n = len(corpus)
    fp = len(fps)
    fpr = fp / n if n else 0.0
    ci_lo, ci_hi = wilson_ci(fp, n)
    lats_sorted = sorted(latencies_ms)

    summary = {
        "total_benign": n,
        "false_positives": fp,
        "true_negatives": n - fp,
        "fpr_percent": round(fpr * 100, 3),
        "specificity_percent": round((1 - fpr) * 100, 3),
        "wilson_95_ci_percent": [round(ci_lo * 100, 3), round(ci_hi * 100, 3)],
        "latency_ms": {
            "mean": round(sum(latencies_ms) / n, 4),
            "p50": round(lats_sorted[int(n * 0.50)], 4),
            "p95": round(lats_sorted[min(n - 1, int(n * 0.95))], 4),
            "p99": round(lats_sorted[min(n - 1, int(n * 0.99))], 4),
        },
        "by_category": by_cat,
        "sample_false_positives": fps[:25],
    }

    with open(os.path.join(RESULTS_DIR, "fpr_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(RESULTS_DIR, "fpr_cases.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"\n=== Stage-II WS2: False Positive Rate Evaluation ===")
    print(f"Benign Requests/Responses : {n}")
    print(f"False Positives (FP)      : {fp}")
    print(f"FPR                       : {summary['fpr_percent']}%  (95% Wilson CI: [{summary['wilson_95_ci_percent'][0]}%, {summary['wilson_95_ci_percent'][1]}%])")
    print(f"Specificity               : {summary['specificity_percent']}%")
    print(f"Latency (mean / p95 / p99): {summary['latency_ms']['mean']} / {summary['latency_ms']['p95']} / {summary['latency_ms']['p99']} ms")
    if fps:
        print("\nTop False Positives:")
        for e in fps[:10]:
            print(f"  - [{e['id']}] ({e['category']}/{e['layer']}) {e['reason']} :: {str(e['payload'])[:90]}")
    else:
        print("\n[+] Zero false positives across all benign categories!")


if __name__ == "__main__":
    main()
