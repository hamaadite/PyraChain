import json


def load_stages():
    file_path = "mapping/cyber_kill_chain.json"

    with open(file_path, "r", encoding="utf-8") as file:
        stages = json.load(file)

    return stages


def display_stages(stages):
    print("\n--- PyraChain Cyber Kill Chain Report ---")

    for stage in stages:
        print(f"\nStage {stage['stage_id']}: {stage['stage']}")
        print(f"Description: {stage['description']}")
        print(f"Defensive focus: {stage['defensive_focus']}")


def main():
    stages = load_stages()
    display_stages(stages)


if __name__ == "__main__":
    main()
