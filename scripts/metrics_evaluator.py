import json
from evidence_engine import evaluate_rule


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def safe_divide(a, b):
    return round(a / b, 4) if b else 0.0


def main():
    cases = load_json("experiments/controlled_test_cases.json")
    rules = load_json("rules/observation_rules.json")

    rule = rules[0]

    tp = 0
    fp = 0
    tn = 0
    fn = 0

    for case in cases:
        actual = evaluate_rule(case["event"], rule)
        expected = case["expected_observation"]

        if actual and expected:
            tp += 1
        elif actual and not expected:
            fp += 1
        elif not actual and not expected:
            tn += 1
        else:
            fn += 1

    total = len(cases)

    precision = safe_divide(tp, tp + fp)
    recall = safe_divide(tp, tp + fn)
    specificity = safe_divide(tn, tn + fp)
    accuracy = safe_divide(tp + tn, total)

    f1 = safe_divide(
        2 * precision * recall,
        precision + recall
    )

    report = {
        "total_tests": total,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "accuracy": accuracy,
        "f1_score": f1,
        "evaluation_scope": "synthetic process-presence tests"
    }

    print("\n--- PyraChain Evaluation Metrics ---")
    print(f"Total tests: {total}")
    print(f"TP: {tp}")
    print(f"FP: {fp}")
    print(f"TN: {tn}")
    print(f"FN: {fn}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")
    print(f"Specificity: {specificity:.2%}")
    print(f"Accuracy: {accuracy:.2%}")
    print(f"F1-score: {f1:.2%}")

    with open(
        "results/metrics_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("\n[+] Metrics saved to results/metrics_report.json")


if __name__ == "__main__":
    main()
