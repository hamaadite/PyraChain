
import json
from pathlib import Path
from evidence_engine import evaluate_rule


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    cases = load_json("experiments/controlled_test_cases.json")
    rules = load_json("rules/observation_rules.json")

    if not cases:
        raise ValueError("No test cases found.")

    if not rules:
        raise ValueError("No observation rules found.")

    passed = 0
    failed = 0
    total_evaluations = 0
    results = []

    print("\n--- PyraChain Multi-Rule Controlled Test Results ---")

    for case in cases:
        expectations = case.get("expected_observations", {})

        for rule in rules:
            rule_id = rule["rule_id"]

            if rule_id not in expectations:
                raise ValueError(
                    f"Missing expected observation for "
                    f"{case['test_id']} and {rule_id}."
                )

            expected = expectations[rule_id]

            if not isinstance(expected, bool):
                raise ValueError(
                    f"Expected observation for "
                    f"{case['test_id']} and {rule_id} must be true or false."
                )

            actual = evaluate_rule(case["event"], rule)
            success = actual == expected

            total_evaluations += 1

            if success:
                passed += 1
                status = "PASS"
            else:
                failed += 1
                status = "FAIL"

            result = {
                "test_id": case["test_id"],
                "description": case["description"],
                "rule_id": rule_id,
                "expected_observation": expected,
                "actual_observation": actual,
                "passed": success
            }

            results.append(result)

            print(
                f"{status} | {case['test_id']} | "
                f"{rule_id} | {case['description']}"
            )

    report = {
        "evaluation_name": "PyraChain Multi-Rule Controlled Tests",
        "total_test_cases": len(cases),
        "rules_evaluated": len(rules),
        "total_rule_evaluations": total_evaluations,
        "passed": passed,
        "failed": failed,
        "status": "passed" if failed == 0 else "failed",
        "results": results,
        "note": (
            "Tests evaluate controlled telemetry observations. "
            "They do not establish malicious attack detection."
        )
    }

    output_path = Path("results/controlled_test_report.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- Summary ---")
    print(f"Test cases: {len(cases)}")
    print(f"Rules evaluated: {len(rules)}")
    print(f"Total evaluations: {total_evaluations}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"[+] Test report saved to {output_path}")


if __name__ == "__main__":
    main()
