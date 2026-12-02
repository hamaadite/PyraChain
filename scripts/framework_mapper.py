import json


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    events_path = "results/normalized_events.jsonl"
    mapping_path = "mapping/attack_mapping.json"

    with open(events_path, "r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file if line.strip()]

    attack_references = load_json(mapping_path)

    mapped_events = []

    for event in events:
        if not event.get("process"):
            continue

        for reference in attack_references:
            mapped_events.append({
                "timestamp": event.get("timestamp"),
                "host": event.get("host"),
                "process": event.get("process"),
                "dataset": event.get("dataset"),
                "reference_id": reference.get("technique_id"),
                "reference_name": reference.get("technique_name"),
                "mapping_status": "reference_only",
                "confidence": "unvalidated",
                "source_document": event.get("document_id")
            })

    report = {
        "input_events": len(events),
        "process_events_considered": sum(
            1 for event in events if event.get("process")
        ),
        "reference_matches": len(mapped_events),
        "warning": (
            "These are reference associations, not confirmed detections. "
            "Process presence alone does not prove a technique."
        ),
        "results": mapped_events
    }

    output_path = "results/framework_mapping_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Framework Mapping ---")
    print(f"Input events: {report['input_events']}")
    print(f"Events with process data: {report['process_events_considered']}")
    print(f"Reference associations: {report['reference_matches']}")
    print(f"[+] Saved to {output_path}")


if __name__ == "__main__":
    main()
