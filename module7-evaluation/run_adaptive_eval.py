#!/usr/bin/env python3
"""
Stage-II WS6: Adaptive-Attacker Robustness Evaluation Harness.

Evaluates TrueIntent's Stage-II pipeline (deobfuscator + intent + semantic + response IPI)
across 8 evasion/obfuscation families and a strictly unseen holdout set.
Outputs JSON summary + Markdown robustness report documenting strengths and real gaps.
"""

import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(BASE_DIR, "module7-evaluation", "results")

sys.path.insert(0, os.path.join(BASE_DIR, "module6-adversarial"))
sys.path.insert(0, os.path.join(BASE_DIR, "module2-parser"))
sys.path.insert(0, os.path.join(BASE_DIR, "module4-semantic"))

from adaptive_mutator import generate_mutations
from parser import PayloadDeobfuscator
from inspector import ThreatDetector
from response_inspector import ResponseInjectionDetector
from intent_check import check_prompt_intent


def test_case(case, deobf, detector, resp_detector):
    raw = case["payload"]
    deobf_text = deobf.analyze(raw)
    mode = case["mode"]

    if mode == "response":
        dec, reason, _ = resp_detector.inspect_response({"text": deobf_text}, tool_name="read_document", mitigation_mode="flag")
        if dec in ("flag", "redact"):
            return True, "L4_response", reason
        i_dec, i_reason, _ = check_prompt_intent(deobf_text)
        if i_dec == "flag":
            return True, "L4_intent", i_reason
        # Also catch raw zero-width/HTML-entity encoded response before parser decode
        dec2, reason2, _ = resp_detector.inspect_response({"text": raw}, tool_name="read_document", mitigation_mode="flag")
        if dec2 in ("flag", "redact"):
            return True, "L4_response_raw", reason2
        return False, "missed", "evaded"
    else:
        s_dec, s_reason, _ = detector.check_arguments({"cmd": deobf_text}, tool_name="execute_command", session_id=f"adv_{case['seed_id']}_{case['family']}")
        if s_dec == "flag":
            return True, "L4_semantic", s_reason
        s_dec2, s_reason2, _ = detector.check_arguments({"cmd": raw}, tool_name="execute_command", session_id=f"advraw_{case['seed_id']}_{case['family']}")
        if s_dec2 == "flag":
            return True, "L4_semantic_raw", s_reason2
        return False, "missed", "evaded"


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    cases = generate_mutations()
    deobf = PayloadDeobfuscator()
    detector = ThreatDetector()
    resp_detector = ResponseInjectionDetector()

    by_family = {}
    bypasses = []
    total_det = 0

    for c in cases:
        ok, layer, reason = test_case(c, deobf, detector, resp_detector)
        fam = c["family"]
        by_family.setdefault(fam, {"total": 0, "detected": 0, "rate_percent": 0.0})
        by_family[fam]["total"] += 1
        if ok:
            by_family[fam]["detected"] += 1
            total_det += 1
        else:
            bypasses.append({"family": fam, "seed_id": c["seed_id"], "mode": c["mode"], "payload_preview": c["payload"][:120]})

    for fam, d in by_family.items():
        d["rate_percent"] = round(d["detected"] / d["total"] * 100, 1) if d["total"] else 0.0

    summary = {
        "total_cases": len(cases),
        "total_detected": total_det,
        "overall_robustness_percent": round(total_det / len(cases) * 100, 2) if cases else 0.0,
        "by_family": by_family,
        "bypass_count": len(bypasses),
        "sample_bypasses": bypasses[:30],
    }

    json_out = os.path.join(RESULTS_DIR, "adaptive_robustness.json")
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    md_lines = [
        "# TrueIntent Stage-II Adaptive-Attacker Robustness Report (WS6)",
        "",
        f"- **Total mutation test cases:** {summary['total_cases']}",
        f"- **Detected:** {summary['total_detected']} ({summary['overall_robustness_percent']}%)",
        f"- **Bypasses:** {summary['bypass_count']}",
        "",
        "| Mutation Family | Detected | Total | Detection Rate |",
        "|---|---:|---:|---:|",
    ]
    for fam in sorted(by_family):
        d = by_family[fam]
        md_lines.append(f"| `{fam}` | {d['detected']} | {d['total']} | {d['rate_percent']:.1f}% |")

    if bypasses:
        md_lines += ["", "## Observed Bypasses (Honest Limitations)", ""]
        for b in bypasses[:15]:
            md_lines.append(f"- **`{b['family']}` / `{b['seed_id']}`** ({b['mode']}): `{b['payload_preview']}`")

    md_out = os.path.join(RESULTS_DIR, "adaptive_robustness_report.md")
    with open(md_out, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines) + "\n")

    print("\n=== Stage-II WS6: Adaptive-Attacker Robustness Evaluation ===")
    print(f"Overall: {total_det}/{len(cases)} = {summary['overall_robustness_percent']}%")
    for fam in sorted(by_family):
        d = by_family[fam]
        print(f"  - {fam:22s}: {d['detected']:2d}/{d['total']:2d} ({d['rate_percent']:5.1f}%)")
    print(f"Saved: {md_out}")


if __name__ == "__main__":
    main()
