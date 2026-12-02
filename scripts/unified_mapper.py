import json


def load_phases():
    file_path = "mapping/unified_kill_chain.json"

    with open(file_path, "r", encoding="utf-8") as file:
        phases = json.load(file)

    return phases


def display_phases(phases):
    print("\n--- PyraChain Unified Kill Chain Report ---")

    for phase in phases:
        print(f"\nPhase {phase['phase_id']}: {phase['phase']}")
        print(f"Description: {phase['description']}")
        print(f"Defensive focus: {phase['defensive_focus']}")


def main():
    phases = load_phases()
    display_phases(phases)


if __name__ == "__main__":
    main()
