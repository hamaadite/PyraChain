import json


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    evidence = load_json("results/evidence_report.json")
    relationships = load_json("mapping/framework_relationships.json")

    report = {
        "project": "PyraChain",
        "total_events_analyzed": evidence["total_events"],
        "observations_generated": evidence["observations_generated"],
        "framework_dimensions": relationships["frameworks"],
        "relationship_model": relationships["relationship_model"],
        "analysis_status": "exploratory",
        "limitations": [
            "Framework relationships are conceptual.",
            "No framework equivalence has been validated.",
            "Telemetry observations are not confirmed detections.",
            "This report does not establish malicious activity."
        ]
    }

    output_path = "results/correlation_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Correlation Report ---")
    print(f"Events analyzed: {report['total_events_analyzed']}")
    print(f"Observations: {report['observations_generated']}")
    print(f"Framework dimensions: {len(report['framework_dimensions'])}")
    print(f"Status: {report['analysis_status']}")
    print(f"[+] Saved to {output_path}")


if __name__ == "__main__":
    main()
