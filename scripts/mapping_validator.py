import json


VALID_STATUSES = {
    "unvalidated",
    "validated",
    "rejected",
    "not_assigned"
}


def main():
    input_path = "mapping/evidence_mappings.json"

    with open(input_path, "r", encoding="utf-8") as file:
        mappings = json.load(file)

    issues = []
    seen_ids = set()

    required_fields = [
        "mapping_id",
        "evidence_type",
        "required_fields",
        "validation"
    ]

    framework_fields = [
        "attack_mapping",
        "cyber_kill_chain",
        "unified_kill_chain",
        "pyramid_of_pain"
    ]

    for index, mapping in enumerate(mappings):

        for field in required_fields:
            if field not in mapping:
                issues.append(
                    f"Record {index}: missing {field}"
                )

        mapping_id = mapping.get("mapping_id")

        if mapping_id:
            if mapping_id in seen_ids:
                issues.append(
                    f"Record {index}: duplicate mapping_id {mapping_id}"
                )
            seen_ids.add(mapping_id)

        validation = mapping.get("validation", {})
        status = validation.get("status")

        if status not in VALID_STATUSES:
            issues.append(
                f"Record {index}: invalid validation status {status}"
            )

        for framework in framework_fields:
            if framework not in mapping:
                issues.append(
                    f"Record {index}: missing {framework}"
                )

    report = {
        "total_mappings": len(mappings),
        "issues_found": len(issues),
        "structural_validation": (
            "passed" if not issues else "failed"
        ),
        "issues": issues,
        "note": (
            "Structural validation does not establish "
            "the scientific validity of framework mappings."
        )
    }

    output_path = "results/mapping_validation_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Mapping Validation ---")
    print(f"Mappings checked: {report['total_mappings']}")
    print(f"Issues found: {report['issues_found']}")
    print(f"Status: {report['structural_validation']}")

    for issue in issues:
        print(f"[!] {issue}")

    print(f"[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
