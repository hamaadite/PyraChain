
import json
from pathlib import Path
from evidence_engine import evaluate_rule


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def safe_divide(a, b):
    return round(a / b, 4) if b else 0.0


def calculate_metrics(results):
    tp = fp = tn = fn = 0

    for result in results:
        if result["actual_observation"] and result["expected_observation"]:
            tp += 1
        elif result["actual_observation"] and not result["expected_observation"]:
            fp += 1
        elif not result["actual_observation"] and not result["expected_observation"]:
            tn += 1
        else:
            fn += 1

    total = tp + fp + tn + fn

    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    specificity = safe_divide(tn, tn + fp)
    accuracy = safe_divide(tp + tn, total)

    f1 = safe_divide(
        2 * precision * recall,
        precision + recall
    )

    return {
        "total_tests": total,
        "passed_tests": sum(r["passed"] for r in results),
        "failed_tests": sum(not r["passed"] for r in results),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "accuracy": accuracy,
        "f1_score": f1
    }


def main():
    cases = load_json("experiments/controlled_test_cases.json")
    rules = load_json("rules/observation_rules.json")

    if not cases:
        raise ValueError("No test cases found.")

    if not rules:
        raise ValueError("No observation rules found.")

    rule_reports = []
    all_results = []

    for rule in rules:
        rule_results = []

        for case in cases:
            expectations = case.get("expected_observations", {})

            if rule["rule_id"] not in expectations:
                continue

            actual = evaluate_rule(case["event"], rule)
            expected = expectations[rule["rule_id"]]

            if not isinstance(expected, bool):
                raise ValueError(
                    f"Expected observation for {case['test_id']} "
                    f"and {rule['rule_id']} must be true or false."
                )

            result = {
                "test_id": case["test_id"],
                "description": case["description"],
                "rule_id": rule["rule_id"],
                "expected_observation": expected,
                "actual_observation": actual,
                "outcome": (
                    "TP" if actual and expected else
                    "FP" if actual and not expected else
                    "TN" if not actual and not expected else
                    "FN"
                ),
                "passed": actual == expected
            }

            rule_results.append(result)
            all_results.append(result)

        if not rule_results:
            raise ValueError(
                f"No labelled test cases found for {rule['rule_id']}."
            )

        rule_reports.append({
            "rule_id": rule["rule_id"],
            "rule_name": rule["name"],
            **calculate_metrics(rule_results),
            "test_results": rule_results
        })

    report = {
        "evaluation_name": "PyraChain Multi-Rule Controlled Observation Evaluation",
        "rules_evaluated": len(rule_reports),
        "total_rule_evaluations": len(all_results),
        "rule_reports": rule_reports,
        "evaluation_scope": (
            "Synthetic and controlled telemetry observation tests. "
            "Metrics are calculated independently for each observation rule. "
            "They do not measure malicious attack detection."
        )
    }

    output_path = Path("results/metrics_report.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Multi-Rule Evaluation ---")

    for item in rule_reports:
        print(f"\nRule: {item['rule_id']} - {item['rule_name']}")
        print(f"Tests: {item['total_tests']}")
        print(f"Passed: {item['passed_tests']}")
        print(f"Failed: {item['failed_tests']}")
        print(
            f"TP: {item['true_positives']} | "
            f"FP: {item['false_positives']} | "
            f"TN: {item['true_negatives']} | "
            f"FN: {item['false_negatives']}"
        )
        print(f"Precision: {item['precision']:.2%}")
        print(f"Recall: {item['recall']:.2%}")
        print(f"Specificity: {item['specificity']:.2%}")
        print(f"Accuracy: {item['accuracy']:.2%}")
        print(f"F1-score: {item['f1_score']:.2%}")

    print(f"\n[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
