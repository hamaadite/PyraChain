
import json
import os
import shlex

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


def get_command_tokens(command):
    if not isinstance(command, str) or not command.strip():
        return []

    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def is_interpreter(value):
    if not isinstance(value, str) or not value.strip():
        return False

    executable_name = os.path.basename(value.strip()).lower()

    interpreter_names = {
        "python",
        "python2",
        "python3",
        "python.exe",
        "python3.exe",
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "csh",
        "tcsh",
        "pwsh",
        "powershell",
        "powershell.exe",
        "cmd.exe",
        "perl",
        "ruby",
        "wscript.exe",
        "cscript.exe"
    }

    if executable_name in interpreter_names:
        return True

    if executable_name.startswith("python"):
        suffix = executable_name[6:]
        if suffix.startswith(("2", "3")) and suffix[1:].replace(".", "").isdigit():
            return True

    return False


def evaluate_attack_mapping(observation):

    if observation.get("observation") != "command_execution_observed":
        return {
            "technique_id": None,
            "technique_name": None,
            "status": "unassigned",
            "confidence": "insufficient_evidence",
            "reason": "This observation is not a command execution event."
        }

    context = observation.get("event_context", {})

    executable = context.get("process_executable")
    command_line = context.get("process_command_line")
    auditd_command = context.get("auditd_command")

    # Check the actual executable field first.
    interpreter_found = is_interpreter(executable)

    # Only inspect the first command token, not every argument.
    command_tokens = get_command_tokens(command_line)

    if not command_tokens:
        command_tokens = get_command_tokens(auditd_command)

    if command_tokens and is_interpreter(command_tokens[0]):
        interpreter_found = True

    if interpreter_found:
        return {
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "status": "candidate",
            "confidence": "requires_review",
            "reason": (
                "An interpreter executable or command was identified. "
                "This is a candidate mapping for analyst review only. "
                "Malicious intent and adversary activity have not "
                "been established."
            )
        }

    return {
        "technique_id": None,
        "technique_name": None,
        "status": "unassigned",
        "confidence": "insufficient_evidence",
        "reason": (
            "No qualifying command interpreter executable was identified."
        )
    }


def main():

    evidence = load_json(EVIDENCE_PATH)
    attack = load_json(ATTACK_PATH)
    cyber = load_json(CYBER_PATH)
    unified = load_json(UNIFIED_PATH)
    pyramid = load_json(PYRAMID_PATH)
    relationships = load_json(RELATIONSHIPS_PATH)

    integrated_observations = []

    attack_candidates = 0
    attack_unassigned = 0

    for observation in evidence["observations"]:

        attack_mapping = evaluate_attack_mapping(observation)

        if attack_mapping["status"] == "candidate":
            attack_candidates += 1
        else:
            attack_unassigned += 1

        integrated_observations.append({
            "rule_id": observation["rule_id"],
            "observation": observation["observation"],
            "timestamp": observation["timestamp"],
            "host": observation["host"],
            "source_document": observation["source_document"],
            "evidence": observation["evidence"],
            "event_context": observation.get("event_context", {}),
            "evidence_status": observation["observation_status"],

            "framework_mappings": {
                "mitre_attack": attack_mapping,

                "cyber_kill_chain": {
                    "stage": None,
                    "status": "unassigned",
                    "reason": (
                        "No validated stage mapping criteria "
                        "have been implemented."
                    )
                },

                "unified_kill_chain": {
                    "phase": None,
                    "status": "unassigned",
                    "reason": (
                        "No validated phase mapping criteria "
                        "have been implemented."
                    )
                },

                "pyramid_of_pain": {
                    "level": None,
                    "status": "unassigned",
                    "reason": (
                        "No validated Pyramid of Pain classification "
                        "criteria have been implemented."
                    )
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
            "mitre_attack_candidates": attack_candidates,
            "mitre_attack_unassigned": attack_unassigned,
            "cyber_kill_chain_assigned": 0,
            "unified_kill_chain_assigned": 0,
            "pyramid_of_pain_assigned": 0,
            "mapping_policy": (
                "Candidate mappings identify potentially relevant "
                "telemetry and require human review. They do not "
                "represent confirmed attacks or validated detections."
            )
        },

        "observations": integrated_observations,

        "scope_note": (
            "This report integrates evidence-based telemetry observations "
            "with framework definitions. ATT&CK candidates require review. "
            "Other framework mappings remain unassigned until explicit "
            "mapping criteria are implemented and tested. The report "
            "does not claim confirmed attacks or validated detection coverage."
        )
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n--- PyraChain Framework Integration Engine ---")
    print(f"Input events: {report['input_events']}")
    print(f"Evidence observations: {report['evidence_observations']}")
    print(f"Observations integrated: {len(integrated_observations)}")

    print("\n--- MITRE ATT&CK Results ---")
    print("Confirmed assignments: 0")
    print(f"Candidates: {attack_candidates}")
    print(f"Unassigned: {attack_unassigned}")

    print("\n--- Other Framework Assignments ---")
    print("Cyber Kill Chain: 0")
    print("Unified Kill Chain: 0")
    print("Pyramid of Pain: 0")

    print(f"\n[+] Report saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
