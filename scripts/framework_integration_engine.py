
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
        if suffix.startswith(("2", "3")):
            return suffix[1:].replace(".", "").isdigit()

    return False


def unassigned_attack(reason):
    return {
        "technique_id": None,
        "technique_name": None,
        "status": "unassigned",
        "confidence": "insufficient_evidence",
        "reason": reason
    }


def evaluate_attack_mapping(observation):

    if observation.get("observation") != "command_execution_observed":
        return unassigned_attack(
            "This observation is not a command execution event."
        )

    context = observation.get("event_context", {})

    executable = context.get("process_executable")
    command_line = context.get("process_command_line")
    auditd_command = context.get("auditd_command")

    command_tokens = get_command_tokens(command_line)

    if not command_tokens:
        command_tokens = get_command_tokens(auditd_command)

    executable_is_interpreter = is_interpreter(executable)

    command_is_interpreter = (
        bool(command_tokens)
        and is_interpreter(command_tokens[0])
    )

    if not executable_is_interpreter and not command_is_interpreter:
        return unassigned_attack(
            "No qualifying command interpreter executable was identified."
        )

    # Exclude only the known controlled PyraChain echo test.
    command_text = " ".join(command_tokens)

    is_simple_echo_test = (
        command_is_interpreter
        and "-c" in command_tokens
        and command_tokens.index("-c") + 1 < len(command_tokens)
        and command_tokens[
            command_tokens.index("-c") + 1
        ].lower() == "echo"
        and "PYRACHAIN-TEST-" in command_text
    )

    if is_simple_echo_test:
        return unassigned_attack(
            "A known benign PyraChain echo test command was observed. "
            "This controlled test does not establish adversary activity."
        )

    script_extensions = (
        ".py",
        ".pyw",
        ".sh",
        ".bash",
        ".ps1",
        ".pl",
        ".rb",
        ".js",
        ".vbs"
    )

    executes_script = any(
        token.lower().endswith(script_extensions)
        for token in command_tokens[1:]
    )

    interpreter_options = {
        "-c",
        "-e",
        "-command",
        "-encodedcommand"
    }

    uses_execution_option = any(
        token.lower() in interpreter_options
        for token in command_tokens[1:]
    )

    if not executes_script and not uses_execution_option:
        return unassigned_attack(
            "Interpreter command identified, but no explicit script "
            "execution or command-execution option was observed."
        )

    return {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "status": "candidate",
        "confidence": "requires_review",
        "reason": (
            "An interpreter execution pattern was identified. "
            "This is a candidate mapping for analyst review only. "
            "Malicious intent and adversary activity have not "
            "been established."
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

        "input_events": evidence.get("input_events", 0),

        "evidence_observations": len(evidence["observations"]),

        "framework_definitions": {
            "mitre_attack": attack,
            "cyber_kill_chain": cyber,
            "unified_kill_chain": unified,
            "pyramid_of_pain": pyramid
        },

        "framework_relationships": relationships,

        "integration_summary": {
            "observations_processed": len(integrated_observations),

            "mitre_attack": {
                "candidates": attack_candidates,
                "unassigned": attack_unassigned
            },

            "cyber_kill_chain": 0,
            "unified_kill_chain": 0,
            "pyramid_of_pain": 0
        },

        "observations": integrated_observations,

        "scope_note": (
            "Framework assignments are conservative candidate mappings. "
            "A candidate is not a confirmed detection or proof of malicious "
            "activity. Cyber Kill Chain, Unified Kill Chain and Pyramid of "
            "Pain assignments remain unimplemented pending validated criteria."
        )
    }

    os.makedirs("results", exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print("\n--- Framework Integration Summary ---")
    print("Input events:", report["input_events"])
    print("Evidence observations:", report["evidence_observations"])

    print("\nMITRE ATT&CK:")
    print("Candidates:", attack_candidates)
    print("Unassigned:", attack_unassigned)

    print("\nOther Framework Assignments:")
    print("Cyber Kill Chain: 0")
    print("Unified Kill Chain: 0")
    print("Pyramid of Pain: 0")

    print("\n[+] Report saved to", OUTPUT_PATH)


if __name__ == "__main__":
    main()
