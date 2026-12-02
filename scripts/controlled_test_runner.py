import json
from evidence_engine import evaluate_rule


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    cases = load_json("experiments/controlled_test_cases.json")
    rules = load_json("rules/observation_rules.json")

    passed = 0
    failed = 0

    print("\n--- PyraChain Controlled Test Results ---")

    for case in cases:
        rule = rules[0]

        actual = evaluate_rule(case["event"], rule)
        expected = case["expected_observation"]

        if actual == expected:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"

        print(f"{status} | {case['test_id']} | {case['description']}")

    print("\n--- Summary ---")
    print(f"Total tests: {len(cases)}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")

    report = {
        "total_tests": len(cases),
        "passed": passed,
        "failed": failed,
        "status": "passed" if failed == 0 else "failed",
        "note": "Tests evaluate process-presence observations only."
    }

    with open(
        "results/controlled_test_report.json",
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    print("[+] Test report saved.")


if __name__ == "__main__":
    main()
