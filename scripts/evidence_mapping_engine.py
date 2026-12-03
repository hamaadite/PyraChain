import json
from collections import Counter


RULES_PATH = "mapping/evidence_based_rules.json"
EVENTS_PATH = "results/normalized_events.jsonl"
OUTPUT_PATH = "results/evidence_mapping_report.json"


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


def normalize_values(value):
    if isinstance(value, list):
        return value

    if value is None:
        return []

    return [value]


def selector_matches(event_value, allowed_values):
    event_values = normalize_values(event_value)
    return bool(set(event_values) & set(allowed_values))


def has_value(value):
    return value is not None and value != "" and value != []


def evaluate_rule(event, rule):

    if not selector_matches(
        event.get("event_module"),
        rule["required_event_module"]
    ):
        return False

    if not selector_matches(
        event.get("event_category"),
        rule["required_event_category"]
    ):
        return False

    if not selector_matches(
        event.get("event_action"),
        rule["required_event_action"]
    ):
        return False

    return True


def main():

    rules = load_json(RULES_PATH)
    events = load_events(EVENTS_PATH)

    observations = []
    summaries = []

    for rule in rules:

        matched = 0
        complete = 0
        incomplete = 0
        missing_fields = Counter()

        for event in events:

            if not evaluate_rule(event, rule):
                continue

            matched += 1

            missing = [
                field
                for field in rule["required_evidence"]
                if not has_value(event.get(field))
            ]

            evidence = {
                field: event.get(field)
                for field in rule["required_evidence"]
                if has_value(event.get(field))
            }

            if missing:
                incomplete += 1
                missing_fields.update(missing)
                observation_status = "incomplete_evidence"
            else:
                complete += 1
                observation_status = "evidence_complete_observation_only"

            observations.append({
                "rule_id": rule["rule_id"],
                "observation": rule["observation"],
                "timestamp": event.get("timestamp"),
                "host": event.get("host"),
                "source_document": event.get("document_id"),
                "evidence": evidence,
                "event_context": event,
                "missing_fields": missing,
                "observation_status": observation_status,
                "mapping_status": rule["mapping_status"],
                "attack_mapping": None,
                "attack_framework": rule["attack_framework"],
                "reason": rule["reason"]
            })

        summaries.append({
            "rule_id": rule["rule_id"],
            "observation": rule["observation"],
            "selector_matches": matched,
            "complete_evidence": complete,
            "incomplete_evidence": incomplete,
            "missing_field_counts": dict(missing_fields)
        })

    report = {
        "project": "PyraChain",
        "input_events": len(events),
        "rules_evaluated": len(rules),
        "total_observations": len(observations),
        "complete_observations": sum(
            item["complete_evidence"] for item in summaries
        ),
        "incomplete_observations": sum(
            item["incomplete_evidence"] for item in summaries
        ),
        "rule_summaries": summaries,
        "observations": observations,
        "scope_note": (
            "These results represent evidence-based telemetry "
            "observations. They are not confirmed malicious activity "
            "or validated MITRE ATT&CK detections."
        )
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Evidence Mapping Engine ---")
    print(f"Events analysed: {len(events)}")
    print(f"Rules evaluated: {len(rules)}")
    print(f"Observations generated: {len(observations)}")
    print(
        f"Complete observations: "
        f"{report['complete_observations']}"
    )
    print(
        f"Incomplete observations: "
        f"{report['incomplete_observations']}"
    )

    print(f"\n[+] Report saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
