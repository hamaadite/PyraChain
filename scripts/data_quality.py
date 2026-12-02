import json
from collections import Counter


def main():
    input_path = "results/normalized_events.jsonl"

    events = []

    with open(input_path, "r", encoding="utf-8") as file:
        for line in file:
            events.append(json.loads(line))

    total = len(events)

    missing_timestamp = sum(
        1 for e in events if not e.get("timestamp")
    )
    missing_host = sum(
        1 for e in events if not e.get("host")
    )
    missing_dataset = sum(
        1 for e in events if not e.get("dataset")
    )
    missing_process = sum(
        1 for e in events if not e.get("process")
    )

    dataset_counts = Counter(
        e.get("dataset") or "unknown"
        for e in events
    )

    report = {
        "total_events": total,
        "missing_timestamp": missing_timestamp,
        "missing_host": missing_host,
        "missing_dataset": missing_dataset,
        "missing_process": missing_process,
        "datasets": dict(dataset_counts),
    }

    print("\n--- PyraChain Data Quality Report ---")
    print(json.dumps(report, indent=4))

    output_path = "results/data_quality_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\n[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
