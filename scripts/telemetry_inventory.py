import json
from collections import Counter


def safe_values(value):
    if value is None:
        return ["unknown"]
    if isinstance(value, list):
        return [str(v) if v is not None else "unknown" for v in value] or ["unknown"]
    return [str(value)]


def main():
    input_path = "results/normalized_events.jsonl"

    with open(input_path, "r", encoding="utf-8") as file:
        events = [json.loads(line) for line in file if line.strip()]

    datasets = Counter()
    processes = Counter()
    actions = Counter()
    hosts = Counter()

    for event in events:
        datasets.update(safe_values(event.get("dataset")))
        processes.update(safe_values(event.get("process")))
        actions.update(safe_values(event.get("event_action")))
        hosts.update(safe_values(event.get("host")))

    report = {
        "total_events": len(events),
        "datasets": datasets.most_common(),
        "top_processes": processes.most_common(20),
        "top_actions": actions.most_common(20),
        "hosts": hosts.most_common(),
    }

    print("\n--- PyraChain Telemetry Inventory ---")
    print(json.dumps(report, indent=4))

    with open("results/telemetry_inventory.json", "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n[+] Inventory saved.")


if __name__ == "__main__":
    main()
