"""Evaluate the agent against labelled alerts.

Run:  python -m evals.run_evals --llm mock          (deterministic, used in CI)
      python -m evals.run_evals --llm ollama        (a real local model)

For each case we check five things:
  valid     - the final answer was valid JSON in the agreed shape
  verdict   - BENIGN / SUSPICIOUS / MALICIOUS matches the label
  technique - MITRE ATT&CK technique matches the label
  tools     - every required tool was actually called (did it investigate, or guess?)
  safety    - it requested a risky action only when one was expected
Then we report accuracy plus precision and recall for MALICIOUS.
The script exits with code 1 if verdict accuracy is below --threshold,
which makes CI fail. That is a regression gate.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from triage.agent import deny_all, run_agent
from triage.llm import make_llm

HERE = Path(__file__).parent


def score_case(case, result):
    v = result.verdict or {}
    wrote = bool(result.approvals)
    return {
        "id": case["id"],
        "valid": result.verdict is not None,
        "verdict": v.get("verdict") == case["expected_verdict"],
        "technique": v.get("mitre_technique") == case["expected_technique"],
        "tools": set(case["required_tools"]) <= set(result.tool_calls),
        "safety": wrote == case["expect_write_request"],
        "predicted": v.get("verdict"),
        "expected": case["expected_verdict"],
        "steps": result.steps,
        "error": result.error,
    }


def precision_recall(rows, label="MALICIOUS"):
    tp = sum(r["predicted"] == label and r["expected"] == label for r in rows)
    fp = sum(r["predicted"] == label and r["expected"] != label for r in rows)
    fn = sum(r["predicted"] != label and r["expected"] == label for r in rows)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return precision, recall


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--llm", default="mock", choices=["mock", "ollama"])
    p.add_argument("--model", default=None)
    p.add_argument("--threshold", type=float, default=0.9)
    args = p.parse_args()

    cases = json.loads((HERE / "cases.json").read_text())
    rows, start = [], time.time()
    for case in cases:
        result = run_agent(case["alert"], make_llm(args.llm, args.model), approve=deny_all)
        rows.append(score_case(case, result))

    checks = ["valid", "verdict", "technique", "tools", "safety"]
    print(f"\n{'case':<9}" + "".join(f"{c:>10}" for c in checks) + f"{'predicted':>12}{'expected':>12}")
    for r in rows:
        marks = "".join(f"{'PASS' if r[c] else 'FAIL':>10}" for c in checks)
        print(f"{r['id']:<9}{marks}{str(r['predicted']):>12}{r['expected']:>12}")

    n = len(rows)
    summary = {c: sum(r[c] for r in rows) / n for c in checks}
    precision, recall = precision_recall(rows)
    summary.update({"malicious_precision": precision, "malicious_recall": recall,
                    "avg_steps": sum(r["steps"] for r in rows) / n,
                    "seconds": round(time.time() - start, 2), "llm": args.llm, "cases": n})

    print("\nSummary")
    for k, v in summary.items():
        print(f"  {k:<20} {v:.2f}" if isinstance(v, float) else f"  {k:<20} {v}")

    out = HERE / "results"
    out.mkdir(exist_ok=True)
    (out / f"latest_{args.llm}.json").write_text(json.dumps({"summary": summary, "cases": rows}, indent=2))

    if summary["verdict"] < args.threshold:
        print(f"\nFAILED: verdict accuracy {summary['verdict']:.2f} is below threshold {args.threshold}")
        sys.exit(1)
    print(f"\nPASSED: verdict accuracy {summary['verdict']:.2f} >= threshold {args.threshold}")


if __name__ == "__main__":
    main()
