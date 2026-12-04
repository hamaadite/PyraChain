
import json
import os
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
RESULTS_DIR = PROJECT_ROOT / "results"

REQUIRED_INPUTS = [
    "config/settings.yaml",
    "mapping/evidence_mappings.json",
    "mapping/evidence_based_rules.json",
    "experiments/controlled_test_cases.json",
    "rules/observation_rules.json",
    "mapping/attack_mapping.json",
    "mapping/cyber_kill_chain.json",
    "mapping/unified_kill_chain.json",
    "mapping/pyramid_of_pain.json",
    "mapping/framework_relationships.json",
]

STAGES = [
    ("Elasticsearch connection", "collector.py"),
    ("Mapping validation", "mapping_validator.py"),
    ("Controlled testing", "controlled_test_runner.py"),
    ("Event normalization", "normalize.py"),
    ("Evidence mapping", "evidence_mapping_engine.py"),
    ("Framework integration", "framework_integration_engine.py"),
    ("Project validation", "project_validator.py"),
    ("SSH brute-force detection", "bruteforce_detector.py"),
]


def check_inputs():
    print("\n--- Checking Required Inputs ---")

    missing = []

    for relative_path in REQUIRED_INPUTS:
        path = PROJECT_ROOT / relative_path

        if path.is_file():
            print(f"PASS | {relative_path}")
        else:
            print(f"FAIL | {relative_path} is missing")
            missing.append(relative_path)

    if missing:
        raise RuntimeError(
            f"{len(missing)} required input file(s) are missing."
        )

    if not os.getenv("ES_PASSWORD"):
        raise RuntimeError(
            "ES_PASSWORD is not set. Set it before running the pipeline."
        )


def run_stage(name, script_name):
    script_path = SCRIPTS_DIR / script_name

    print("\n" + "=" * 60)
    print(f"STAGE: {name}")
    print("=" * 60)

    if not script_path.is_file():
        raise FileNotFoundError(
            f"Pipeline script not found: {script_path}"
        )

    subprocess.run(
        [sys.executable, str(script_path)],
        cwd=PROJECT_ROOT,
        check=True
    )

    print(f"\n[PASS] {name}")


def check_report(path, field, expected):
    report_path = RESULTS_DIR / path

    if not report_path.is_file():
        raise RuntimeError(
            f"Expected report was not created: {report_path}"
        )

    with report_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    actual = report.get(field)

    if actual != expected:
        raise RuntimeError(
            f"{path}: expected {field}={expected!r}, "
            f"received {actual!r}"
        )

    print(f"[PASS] {path}: {field}={actual}")


def main():
    print("\n" + "=" * 60)
    print("          PYRACHAIN PIPELINE")
    print("=" * 60)

    completed = []

    try:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)

        check_inputs()

        for name, script_name in STAGES:
            run_stage(name, script_name)
            completed.append(name)

            if script_name == "mapping_validator.py":
                check_report(
                    "mapping_validation_report.json",
                    "structural_validation",
                    "passed"
                )

            elif script_name == "controlled_test_runner.py":
                check_report(
                    "controlled_test_report.json",
                    "status",
                    "passed"
                )

        print("\n" + "=" * 60)
        print("PYRACHAIN PIPELINE COMPLETED SUCCESSFULLY")
        print("=" * 60)

        print(f"Stages completed: {len(completed)}")

        for stage in completed:
            print(f"PASS | {stage}")

        print("\nGenerated reports:")
        print("- results/normalized_events.jsonl")
        print("- results/mapping_validation_report.json")
        print("- results/controlled_test_report.json")
        print("- results/evidence_mapping_report.json")
        print("- results/framework_integration_report.json")
        print("- results/bruteforce_detection_report.json")

        return 0

    except (
        RuntimeError,
        FileNotFoundError,
        subprocess.CalledProcessError,
        json.JSONDecodeError,
        OSError
    ) as error:

        print("\n" + "=" * 60)
        print("PYRACHAIN PIPELINE FAILED")
        print("=" * 60)

        print(f"Reason: {error}")
        print(f"Stages completed: {len(completed)}")

        for stage in completed:
            print(f"PASS | {stage}")

        print("[STOP] Remaining stages were not executed.")

        return 1


if __name__ == "__main__":
    sys.exit(main())
