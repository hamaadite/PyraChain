import json


def load_mappings():
    file_path = "mapping/attack_mapping.json"

    with open(file_path, "r", encoding="utf-8") as file:
        mappings = json.load(file)

    return mappings


def display_mappings(mappings):
    print("\n--- PyraChain ATT&CK Mapping Report ---")

    for mapping in mappings:
        print(f"\nDetection ID: {mapping['detection_id']}")
        print(f"Technique ID: {mapping['technique_id']}")
        print(f"Technique: {mapping['technique_name']}")
        print(f"Tactic: {mapping['tactic']}")
        print(f"Confidence: {mapping['confidence']}")
        print(f"Status: {mapping['status']}")

        print("Evidence required:")

        for evidence in mapping["evidence_required"]:
            print(f" - {evidence}")


def main():
    mappings = load_mappings()
    display_mappings(mappings)


if __name__ == "__main__":
    main()
