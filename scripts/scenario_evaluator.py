import json


def load_scenarios(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def classify_event(event):
    process = event.get("process")

    if not process:
        return "insufficient_evidence"

    dataset = event.get("dataset")

    if dataset == "socket":
        return "network_connection_observed"

    if dataset == "file_integrity":
        return "file_activity_observed"

    if dataset == "process":
        if process in ["python", "python3", "bash", "sh"]:
            return "interpreter_execution_observed"

        return "ordinary_process_observation"

    return "unknown_observation"


def main():
    scenarios = load_scenarios(
        "experiments/framework_scenarios.json"
    )

    passed = 0
    failed = 0
    results = []

    print("\n--- PyraChain Scenario Evaluation ---")

    for scenario in scenarios:
        actual = classify_event(scenario["event"])
        expected = scenario["expected_behavior"]

        success = actual == expected

        if success:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"

        print(
            f"{status} | {scenario['scenario_id']} | "
            f"Expected: {expected} | Actual: {actual}"
        )

        results.append({
            "scenario_id": scenario["scenario_id"],
            "expected": expected,
            "actual": actual,
            "passed": success
        })

    report = {
        "total_scenarios": len(scenarios),
        "passed": passed,
        "failed": failed,
        "accuracy": round(passed / len(scenarios), 4)
        if scenarios else 0,
        "results": results,
        "evaluation_scope": "synthetic telemetry classification",
        "limitation": (
            "Correct classification does not establish malicious "
            "activity or validate framework mappings."
        )
    }

    with open(
        "results/scenario_evaluation_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("\n--- Summary ---")
    print(f"Total: {len(scenarios)}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"Accuracy: {report['accuracy']}")
    print("\n[+] Report saved to results/scenario_evaluation_report.json")


if __name__ == "__main__":
    main()
