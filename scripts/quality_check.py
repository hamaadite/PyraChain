import json


def main():
    input_path = "results/normalized_events.jsonl"

    total = 0
    missing_timestamp = 0
    missing_host = 0
    missing_dataset = 0
    missing_process = 0
    datasets = set()

    with open(input_path, "r", encoding="utf-8") as file:
        for line in file:
            event = json.loads(line)
            total += 1

            if not event.get("timestamp"):
                missing_timestamp += 1

            if not event.get("host"):
                missing_host += 1

            if not event.get("dataset"):
                missing_dataset += 1

            if not event.get("process"):
                missing_process += 1

            if event.get("dataset"):
                datasets.add(event["dataset"])

    print("\n--- PyraChain Data Quality Report ---")
    print(f"Total events: {total}")
    print(f"Missing timestamp: {missing_timestamp}")
    print(f"Missing host: {missing_host}")
    print(f"Missing dataset: {missing_dataset}")
    print(f"Missing process: {missing_process}")
    print(f"Unique datasets: {sorted(datasets)}")


if __name__ == "__main__":
    main()
