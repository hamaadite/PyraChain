
import json

EVIDENCE_PATH = "results/evidence_mapping_report.json"
ATTACK_PATH = "mapping/attack_mapping.json"
CYBER_PATH = "mapping/cyber_kill_chain.json"
UNIFIED_PATH = "mapping/unified_kill_chain.json"
PYRAMID_PATH = "mapping/pyramid_of_pain.json"
RELATIONSHIPS_PATH = "mapping/framework_relationships.json"

OUTPUT_PATH = "results/framework_integration_report.json"


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():

    evidence = load_json(EVIDENCE_PATH)
    attack = load_json(ATTACK_PATH)
    cyber = load_json(CYBER_PATH)
    unified = load_json(UNIFIED_PATH)
    pyramid = load_json(PYRAMID_PATH)
    relationships = load_json(RELATIONSHIPS_PATH)

    integrated_observations = []

    for observation in evidence["observations"]:

        integrated_observations.append({
            "rule_id": observation["rule_id"],
            "observation": observation["observation"],
            "timestamp": observation["timestamp"],
            "host": observation["host"],
            "source_document": observation["source_document"],
            "evidence": observation["evidence"],
            "evidence_status": observation["observation_status"],

            "framework_mappings": {
                "mitre_attack": {
                    "technique_id": None,
                    "technique_name": None,
                    "status": "unassigned",
                    "reason": (
                        "No validated ATT&CK technique mapping "
                        "has been established."
                    )
                },
                "cyber_kill_chain": {
                    "stage": None,
                    "status": "unassigned"
                },
                "unified_kill_chain": {
                    "phase": None,
                    "status": "unassigned"
                },
                "pyramid_of_pain": {
                    "level": None,
                    "status": "unassigned"
                }
            }
        })

    report = {
        "project": "PyraChain",
        "report_type": "framework_integration",
        "input_events": evidence["input_events"],
        "evidence_observations": evidence["total_observations"],

        "framework_definitions": {
            "mitre_attack": attack,
            "cyber_kill_chain": cyber,
            "unified_kill_chain": unified,
            "pyramid_of_pain": pyramid
        },

        "framework_relationships": relationships,

        "integration_summary": {
            "observations_processed": len(integrated_observations),
            "mitre_attack_assigned": 0,
            "cyber_kill_chain_assigned": 0,
            "unified_kill_chain_assigned": 0,
            "pyramid_of_pain_assigned": 0,
            "mapping_policy": (
                "Framework mappings remain unassigned until "
                "sufficient supporting evidence and validation exist."
            )
        },

        "observations": integrated_observations,

        "scope_note": (
            "This report integrates evidence-based telemetry "
            "observations with framework definitions. Unassigned "
            "mappings are intentional. The report does not claim "
            "confirmed attacks or validated detection coverage."
        )
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Framework Integration Engine ---")
    print(f"Input events: {report['input_events']}")
    print(f"Evidence observations: {report['evidence_observations']}")
    print(f"Observations integrated: {len(integrated_observations)}")

    print("\n--- Framework Assignments ---")
    for name, count in report["integration_summary"].items():
        if name.endswith("_assigned"):
            print(f"{name}: {count}")

    print(f"\n[+] Report saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
