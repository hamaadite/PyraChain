import json


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def evaluate_rule(event, rule):
    value = event.get(rule["field"])

    if rule["condition"] == "not_empty":
        return value is not None and value != "" and value != []

    return False


def main():
    events_path = "results/normalized_events.jsonl"
    rules_path = "rules/observation_rules.json"

    with open(events_path, "r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file if line.strip()]

    rules = load_json(rules_path)
    observations = []

    for event in events:
        for rule in rules:
            if evaluate_rule(event, rule):
                observations.append({
                    "rule_id": rule["rule_id"],
                    "rule_name": rule["name"],
                    "timestamp": event.get("timestamp"),
                    "host": event.get("host"),
                    "process": event.get("process"),
                    "dataset": event.get("dataset"),
                    "source_document": event.get("document_id"),
                    "classification": rule["classification"],
                    "result": "observed",
                })

    report = {
        "total_events": len(events),
        "rules_evaluated": len(rules),
        "observations_generated": len(observations),
        "results": observations,
        "note": (
            "Observations are not confirmed detections "
            "and do not establish malicious activity."
        ),
    }

    output_path = "results/evidence_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Evidence Engine ---")
    print(f"Events analyzed: {report['total_events']}")
    print(f"Rules evaluated: {report['rules_evaluated']}")
    print(f"Observations generated: {report['observations_generated']}")
    print(f"[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
