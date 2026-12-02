import json
from pathlib import Path
from evidence_engine import evaluate_rule


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def safe_divide(a, b):
    return round(a / b, 4) if b else 0.0


def main():
    cases = load_json("experiments/controlled_test_cases.json")
    rules = load_json("rules/observation_rules.json")

    if not cases:
        raise ValueError("No test cases found.")

    if not rules:
        raise ValueError("No observation rules found.")

    results = []
    rule = rules[0]

    tp = fp = tn = fn = 0

    for case in cases:
        actual = evaluate_rule(case["event"], rule)
        expected = case["expected_observation"]

        if actual and expected:
            outcome = "TP"
            tp += 1
        elif actual and not expected:
            outcome = "FP"
            fp += 1
        elif not actual and not expected:
            outcome = "TN"
            tn += 1
        else:
            outcome = "FN"
            fn += 1

        results.append({
            "test_id": case["test_id"],
            "description": case["description"],
            "rule_id": rule["rule_id"],
            "expected_observation": expected,
            "actual_observation": actual,
            "outcome": outcome,
            "passed": actual == expected
        })

    total = len(cases)

    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    specificity = safe_divide(tn, tn + fp)
    accuracy = safe_divide(tp + tn, total)

    f1 = safe_divide(
        2 * precision * recall,
        precision + recall
    )

    passed = sum(result["passed"] for result in results)

    report = {
        "evaluation_name": "PyraChain Controlled Observation Evaluation",
        "rule_id": rule["rule_id"],
        "rule_name": rule["name"],
        "total_tests": total,
        "passed_tests": passed,
        "failed_tests": total - passed,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "accuracy": accuracy,
        "f1_score": f1,
        "test_results": results,
        "evaluation_scope": (
            "Synthetic and controlled telemetry observation tests. "
            "These metrics do not measure malicious attack detection."
        )
    }

    output_path = Path("results/metrics_report.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Evaluation Metrics ---")
    print(f"Rule: {rule['rule_id']}")
    print(f"Total tests: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {total - passed}")
    print(f"TP: {tp} | FP: {fp} | TN: {tn} | FN: {fn}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"Specificity: {specificity:.2%}")
    print(f"Accuracy: {accuracy:.2%}")
    print(f"F1-score: {f1:.2%}")
    print(f"\n[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
