import json


def main():
    input_path = "results/evidence_report.json"

    with open(input_path, "r", encoding="utf-8") as file:
        evidence_report = json.load(file)

    research_records = []

    for observation in evidence_report["results"]:
        record = {
            "record_id": observation.get("source_document"),
            "timestamp": observation.get("timestamp"),
            "host": observation.get("host"),
            "process": observation.get("process"),
            "dataset": observation.get("dataset"),

            "evidence": {
                "rule_id": observation.get("rule_id"),
                "classification": observation.get("classification"),
                "result": observation.get("result")
            },

            "framework_analysis": {
                "mitre_attack": "not_assessed",
                "cyber_kill_chain": "not_assessed",
                "unified_kill_chain": "not_assessed",
                "pyramid_of_pain": "not_assessed"
            },

            "review": {
                "status": "pending",
                "notes": "Requires manual evidence review."
            }
        }

        research_records.append(record)

    output_path = "results/pyrachain_research_dataset.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(research_records, file, indent=4)

    print("\n--- PyraChain Research Dataset ---")
    print(f"Evidence records: {len(research_records)}")
    print(f"Review status: pending")
    print(f"[+] Dataset saved to {output_path}")


if __name__ == "__main__":
    main()
