import json


def detect_python_process(event):
    return event.get("process") == "python"


def main():
    input_path = "experiments/test_cases.json"
    output_path = "results/experiment_results.jsonl"

    with open(input_path, "r", encoding="utf-8") as file:
        test_cases = json.load(file)

    results = []

    tp = 0
    fp = 0
    tn = 0
    fn = 0

    for test in test_cases:
        expected = test["expected"]
        observed = detect_python_process(test["event"])

        if expected and observed:
            tp += 1
        elif not expected and observed:
            fp += 1
        elif not expected and not observed:
            tn += 1
        elif expected and not observed:
            fn += 1

        result = {
            "test_id": test["id"],
            "description": test["description"],
            "expected": expected,
            "observed": observed,
            "passed": expected == observed,
        }

        results.append(result)

    with open(output_path, "w", encoding="utf-8") as file:
        for result in results:
            file.write(json.dumps(result) + "\n")

    total = len(results)
    passed = sum(result["passed"] for result in results)

    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    specificity = tn / (tn + fp) if (tn + fp) else 0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0
    )

    print("\n--- PyraChain Experiment Report ---")
    print(f"Tests: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {total - passed}")

    print("\n--- Confusion Matrix ---")
    print(f"True Positives: {tp}")
    print(f"False Positives: {fp}")
    print(f"True Negatives: {tn}")
    print(f"False Negatives: {fn}")

    print("\n--- Metrics ---")
    print(f"Precision: {precision:.2f}")
    print(f"Recall: {recall:.2f}")
    print(f"Specificity: {specificity:.2f}")
    print(f"F1 Score: {f1:.2f}")

    print(f"\nResults saved to: {output_path}")


if __name__ == "__main__":
    main()
