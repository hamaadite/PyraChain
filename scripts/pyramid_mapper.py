import json


def load_levels():
    file_path = "mapping/pyramid_of_pain.json"

    with open(file_path, "r", encoding="utf-8") as file:
        levels = json.load(file)

    return levels


def display_levels(levels):
    print("\n--- PyraChain Pyramid of Pain Report ---")

    for level in levels:
        print(f"\nLevel {level['level']}: {level['category']}")
        print(f"Relative pain: {level['relative_pain']}")
        print(f"Defensive value: {level['defensive_value']}")
        print(f"Resilience: {level['resilience']}")


def main():
    levels = load_levels()
    display_levels(levels)


if __name__ == "__main__":
    main()
