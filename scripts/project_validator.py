
import json
import os
import sys

FILES = {
    "Normalized events": "results/normalized_events.jsonl",
    "Evidence report": "results/evidence_mapping_report.json",
    "Integration report": "results/framework_integration_report.json",
    "Controlled test report": "results/controlled_test_report.json",
    "Mapping validation report": "results/mapping_validation_report.json"
}


def check_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    print("\n--- PyraChain Project Validation ---")

    failures = 0

    # Check that all required output files exist and are readable.
    for name, path in FILES.items():

        if not os.path.exists(path):
            print(f"FAIL | {name} | File missing")
            failures += 1
            continue

        try:
            if path.endswith(".jsonl"):
                with open(path, "r", encoding="utf-8") as file:
                    count = sum(1 for line in file if line.strip())

                print(f"PASS | {name} | {count} events")

            else:
                data = check_json(path)
                count = len(data) if isinstance(data, list) else "Valid JSON"

                print(f"PASS | {name} | {count}")

        except (json.JSONDecodeError, OSError) as error:
            print(f"FAIL | {name} | {error}")
            failures += 1

    # Check consistency between evidence and integration reports.
    try:
        evidence = check_json(FILES["Evidence report"])
        integration = check_json(FILES["Integration report"])

        print("\n--- Consistency Checks ---")

        if evidence["total_observations"] == len(integration["observations"]):
            print("PASS | Evidence and integration observation counts match")
        else:
            print("FAIL | Observation counts do not match")
            failures += 1

        if (
            integration["integration_summary"]["observations_processed"]
            == len(integration["observations"])
        ):
            print("PASS | Integration summary matches report")
        else:
            print("FAIL | Integration summary mismatch")
            failures += 1

    except (KeyError, json.JSONDecodeError, OSError, TypeError) as error:
        print(f"FAIL | Consistency check | {error}")
        failures += 1

    print("\n--- Final Result ---")

    if failures == 0:
        print("ALL CHECKS PASSED")
        return 0

    print(f"VALIDATION FAILED: {failures} issue(s) found")
    return 1


if __name__ == "__main__":
    sys.exit(main())
