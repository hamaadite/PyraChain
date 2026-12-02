
import json
from collections import Counter

EVENTS_PATH = "results/normalized_events.jsonl"
RULES_PATH = "mapping/evidence_based_rules.json"
OUTPUT_PATH = "results/detection_report.json"


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_events(path):
    events = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                events.append(json.loads(line))

    return events


def as_list(value):
    """Convert a scalar or list into a consistent list."""
    if value is None:
        return []

    if isinstance(value, list):
        return value

    return [value]


def has_value(value):
    """Check whether an evidence field contains usable data."""
    if value is None:
        return False

    if value == "":
        return False

    if isinstance(value, (list, dict)) and not value:
        return False

    return True


def matches_selector(event_value, allowed_values):
    """Match scalar or list-valued event fields against rule selectors."""
    actual_values = as_list(event_value)
    expected_values = as_list(allowed_values)

    return any(
        actual == expected
        for actual in actual_values
        for expected in expected_values
    )


def event_matches_rule(event, rule):
    """Check whether an event belongs to a rule's scope."""

    selectors = {
        "event_module": "required_event_module",
        "event_category": "required_event_category",
        "event_action": "required_event_action"
    }

    for event_field, rule_field in selectors.items():
        expected = rule.get(rule_field)

        if expected is None:
            continue

        if not matches_selector(event.get(event_field), expected):
            return False

    return True


def evaluate_rule(event, rule):
    """Evaluate evidence completeness for an applicable event."""

    required_fields = rule.get("required_evidence", [])

    missing_evidence = [
        field
        for field in required_fields
        if not has_value(event.get(field))
    ]

    if missing_evidence:
        status = "insufficient_evidence"
    else:
        status = rule.get("mapping_status", "observation_only")

    return {
        "rule_id": rule["rule_id"],
        "observation": rule["observation"],
        "status": status,
        "required_evidence": required_fields,
        "missing_evidence": missing_evidence,
        "attack_mapping": rule.get("attack_mapping"),
        "attack_framework": rule.get("attack_framework"),
        "reason": rule.get("reason")
    }


def build_finding(event, result):
    """Combine the rule result with useful event context."""

    return {
        **result,
        "timestamp": event.get("timestamp"),
        "host": event.get("host"),
        "user": event.get("user"),
        "process": event.get("process"),
        "process_executable": event.get("process_executable"),
        "process_command_line": event.get("process_command_line"),
        "pid": event.get("pid"),
        "dataset": event.get("dataset"),
        "event_module": event.get("event_module"),
        "event_category": event.get("event_category"),
        "event_action": event.get("event_action"),
        "source_ip": event.get("source_ip"),
        "destination_ip": event.get("destination_ip"),
        "destination_port": event.get("destination_port"),
        "file_path": event.get("file_path"),
        "source_document": event.get("document_id")
    }


def main():
    print("--- PyraChain Detection Engine ---")

    events = load_events(EVENTS_PATH)
    rules = load_json(RULES_PATH)

    findings = []

    rule_summary = {
        rule["rule_id"]: {
            "observation": rule["observation"],
            "applicable_events": 0,
            "evidence_complete": 0,
            "insufficient_evidence": 0,
            "missing_fields": {}
        }
        for rule in rules
    }

    unmatched_events = 0
    applicable_evaluations = 0

    for event in events:
        event_matched = False

        for rule in rules:

            if not event_matches_rule(event, rule):
                continue

            event_matched = True
            applicable_evaluations += 1

            result = evaluate_rule(event, rule)
            summary = rule_summary[rule["rule_id"]]

            summary["applicable_events"] += 1

            if result["status"] == "insufficient_evidence":
                summary["insufficient_evidence"] += 1

                for field in result["missing_evidence"]:
                    summary["missing_fields"][field] = (
                        summary["missing_fields"].get(field, 0) + 1
                    )

            else:
                summary["evidence_complete"] += 1

            findings.append(build_finding(event, result))

        if not event_matched:
            unmatched_events += 1

    status_counts = Counter(
        finding["status"] for finding in findings
    )

    report = {
        "project": "PyraChain",
        "report_type": "evidence_based_detection_report",
        "total_events": len(events),
        "rules_loaded": len(rules),
        "applicable_evaluations": applicable_evaluations,
        "findings_generated": len(findings),
        "unmatched_events": unmatched_events,
        "findings_by_status": dict(status_counts),
        "rule_summary": rule_summary,
        "findings": findings,
        "note": (
            "Findings represent observed telemetry and evidence completeness. "
            "They are not confirmed attacks or proof of malicious activity. "
            "An ATT&CK mapping is only assigned when supported by sufficient "
            "behavioural evidence and a justified mapping."
        )
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- Detection Summary ---")
    print(f"Events analyzed: {len(events)}")
    print(f"Rules loaded: {len(rules)}")
    print(f"Applicable evaluations: {applicable_evaluations}")
    print(f"Findings generated: {len(findings)}")
    print(f"Unmatched events: {unmatched_events}")

    print("\n--- Findings by Status ---")
    for status, count in status_counts.items():
        print(f"{status}: {count}")

    print("\n--- Results by Rule ---")
    for rule_id, summary in rule_summary.items():
        print(
            f"{rule_id}: "
            f"applicable={summary['applicable_events']}, "
            f"complete={summary['evidence_complete']}, "
            f"insufficient={summary['insufficient_evidence']}"
        )

    print(f"\n[+] Report saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
