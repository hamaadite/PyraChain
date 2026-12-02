import json


def load_json(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


def main():
    print("\n--- PyraChain Unified Analysis Engine ---")

    attack = load_json("mapping/attack_mapping.json")
    cyber = load_json("mapping/cyber_kill_chain.json")
    unified = load_json("mapping/unified_kill_chain.json")
    pyramid = load_json("mapping/pyramid_of_pain.json")

    report = {
        "project": "PyraChain",
        "frameworks": {
            "mitre_attack": attack,
            "cyber_kill_chain": cyber,
            "unified_kill_chain": unified,
            "pyramid_of_pain": pyramid
        }
    }

    print("\n--- Framework Summary ---")
    print(f"MITRE ATT&CK references: {len(attack)}")
    print(f"Cyber Kill Chain stages: {len(cyber)}")
    print(f"Unified Kill Chain phases: {len(unified)}")
    print(f"Pyramid of Pain levels: {len(pyramid)}")

    output_path = "results/unified_framework_report.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n[+] Frameworks loaded successfully.")
    print(f"[+] Combined report saved to: {output_path}")


if __name__ == "__main__":
    main()
