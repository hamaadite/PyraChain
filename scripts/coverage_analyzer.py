import json
from collections import Counter


def main():
    input_path = "results/normalized_events.jsonl"

    with open(input_path, "r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file if line.strip()]

    total = len(events)

    fields = [
        "timestamp",
        "host",
        "dataset",
        "process",
        "pid",
        "process_command_line",
        "user",
        "source_ip",
        "destination_ip",
        "destination_port",
        "file_path",
    ]

    field_coverage = {}

    for field in fields:
        available = sum(
            1 for event in events
            if event.get(field) not in (None, "", [])
        )

        field_coverage[field] = {
            "available": available,
            "missing": total - available,
            "coverage_percent": round(
                (available / total * 100), 2
            ) if total else 0
        }

    dataset_counts = Counter(
        event.get("dataset") or "unknown"
        for event in events
    )

    report = {
        "total_events": total,
        "field_coverage": field_coverage,
        "dataset_distribution": dict(dataset_counts),
    }

    output_path = "results/coverage_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Coverage Report ---")
    print(f"Total events: {total}")

    print("\nField coverage:")
    for field, stats in field_coverage.items():
        print(
            f"{field}: {stats['coverage_percent']}% "
            f"({stats['available']}/{total})"
        )

    print("\nDataset distribution:")
    for dataset, count in dataset_counts.items():
        print(f"{dataset}: {count}")

    print(f"\n[+] Report saved to {output_path}")


if __name__ == "__main__":
    main()
