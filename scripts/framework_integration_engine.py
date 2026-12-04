
import json
import os
import shlex
import ipaddress

EVIDENCE_PATH = "results/evidence_mapping_report.json"
ATTACK_PATH = "mapping/attack_mapping.json"
CYBER_PATH = "mapping/cyber_kill_chain.json"
UNIFIED_PATH = "mapping/unified_kill_chain.json"
PYRAMID_PATH = "mapping/pyramid_of_pain.json"
RELATIONSHIPS_PATH = "mapping/framework_relationships.json"
FRAMEWORK_RULES_PATH = "mapping/framework_detection_rules.json"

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
        "python", "python2", "python3", "python.exe",
        "python3.exe", "bash", "sh", "zsh", "dash",
        "ksh", "csh", "tcsh", "pwsh", "powershell",
        "powershell.exe", "cmd.exe", "perl", "ruby",
        "wscript.exe", "cscript.exe"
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
            "This is not a command execution observation."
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
        ".py", ".pyw", ".sh", ".bash", ".ps1",
        ".pl", ".rb", ".js", ".vbs"
    )

    executes_script = any(
        token.lower().endswith(script_extensions)
        for token in command_tokens[1:]
    )

    interpreter_options = {
        "-c", "-e", "-command", "-encodedcommand"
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
            "Malicious intent has not been established."
        )
    }


def evaluate_cyber_kill_chain(observation, rules):
    rule = rules.get("cyber_kill_chain", {}).get("file_creation")

    if not rule:
        return {
            "stage": None,
            "status": "unassigned",
            "reason": "No file creation rule is configured."
        }

    if observation.get("observation") != "file_activity_observed":
        return {
            "stage": None,
            "status": "unassigned",
            "reason": "This is not a file activity observation."
        }

    context = observation.get("event_context", {})
    evidence = observation.get("evidence", {})

    file_path = evidence.get("file_path") or context.get("file_path")
    action = context.get("event_action")

    if isinstance(action, list):
        action_matches = rule.get("required_action") in action
    else:
        action_matches = action == rule.get("required_action")

    if not file_path or not action_matches:
        return {
            "stage": None,
            "status": "unassigned",
            "reason": "Required file path or creation action evidence is missing."
        }

    return {
        "stage": rule["stage"],
        "status": rule.get("status", "requires_review"),
        "reason": rule.get("limitation", (
            "File creation alone does not establish adversary installation."
        )),
        "evidence": {
            "file_path": file_path,
            "event_action": action
        }
    }


def evaluate_unified_kill_chain(observation, rules):
    rule = rules.get("unified_kill_chain", {}).get("command_execution")

    if not rule:
        return {
            "phase": None,
            "status": "unassigned",
            "reason": "No command execution rule is configured."
        }

    if observation.get("observation") != "command_execution_observed":
        return {
            "phase": None,
            "status": "unassigned",
            "reason": "This is not a command execution observation."
        }

    context = observation.get("event_context", {})

    executable = context.get("process_executable")
    command_line = (
        context.get("process_command_line")
        or context.get("auditd_command")
    )

    if not executable or not command_line:
        return {
            "phase": None,
            "status": "unassigned",
            "reason": "Required command execution evidence is missing."
        }

    tokens = get_command_tokens(command_line)

    # Avoid treating ordinary sudo-wrapped administrative commands
    # as confirmed or meaningful interpreter execution.
    if not tokens or not is_interpreter(tokens[0]):
        return {
            "phase": None,
            "status": "unassigned",
            "reason": (
                "The recorded command does not begin with a recognised "
                "interpreter. Ordinary command execution is insufficient "
                "for this candidate mapping."
            )
        }

    command_text = " ".join(tokens)

    if "PYRACHAIN-TEST-" in command_text:
        return {
            "phase": None,
            "status": "unassigned",
            "reason": "Known benign PyraChain test activity was excluded."
        }

    return {
        "phase": rule["phase"],
        "status": rule.get("status", "requires_review"),
        "reason": rule.get("limitation", (
            "Interpreter execution alone does not establish adversary activity."
        )),
        "evidence": {
            "process_executable": executable,
            "process_command_line": command_line
        }
    }


def evaluate_pyramid_of_pain(observation, rules):
    pyramid_rules = rules.get("pyramid_of_pain", {})
    context = observation.get("event_context", {})
    evidence = observation.get("evidence", {})

    # 1. Actual file hash
    file_hash = (
        evidence.get("file_hash")
        or context.get("file_hash")
    )

    if isinstance(file_hash, dict):
        file_hash = (
            file_hash.get("sha256")
            or file_hash.get("sha1")
            or file_hash.get("md5")
        )

    if file_hash:
        rule = pyramid_rules.get("hash", {})
        return {
            "level": rule.get("level"),
            "category": rule.get("category"),
            "status": "requires_review",
            "reason": (
                "A file hash was observed. Its threat significance "
                "has not been established."
            ),
            "evidence": {"file_hash": file_hash}
        }

    # 2. Globally routable IP addresses in network observations only
    if observation.get("observation") == "network_connection_observed":
        for field in ("destination_ip", "source_ip"):
            ip_value = evidence.get(field) or context.get(field)

            if not isinstance(ip_value, str) or not ip_value:
                continue

            try:
                address = ipaddress.ip_address(ip_value)
            except ValueError:
                continue

            if address.is_global:
                rule = pyramid_rules.get("ip_address", {})
                return {
                    "level": rule.get("level"),
                    "category": rule.get("category"),
                    "status": "requires_review",
                    "reason": (
                        "A globally routable IP address was observed "
                        "in network telemetry. This does not establish "
                        "malicious activity."
                    ),
                    "evidence": {
                        field: str(address),
                        "process_executable": context.get(
                            "process_executable"
                        ),
                        "destination_port": context.get("destination_port")
                    }
                }

    # 3. Domain name
    domain = (
        evidence.get("domain_name")
        or context.get("domain_name")
    )

    if domain:
        rule = pyramid_rules.get("domain", {})
        return {
            "level": rule.get("level"),
            "category": rule.get("category"),
            "status": "requires_review",
            "reason": (
                "A domain name was observed. Its threat significance "
                "has not been established."
            ),
            "evidence": {"domain_name": domain}
        }

    # 4. Observed host artifact
    file_path = (
        evidence.get("file_path")
        or context.get("file_path")
    )

    if file_path:
        rule = pyramid_rules.get("host_artifact", {})
        return {
            "level": rule.get("level"),
            "category": rule.get("category"),
            "status": "requires_review",
            "reason": (
                "A file path was observed. This is a host artifact "
                "classification, not proof of malicious activity."
            ),
            "evidence": {"file_path": file_path}
        }

    return {
        "level": None,
        "category": None,
        "status": "unassigned",
        "reason": (
            "No supported Pyramid of Pain indicator was found. "
            "Private and local IP addresses are not classified "
            "as external IP indicators."
        )
    }


def main():
    evidence = load_json(EVIDENCE_PATH)
    attack = load_json(ATTACK_PATH)
    cyber = load_json(CYBER_PATH)
    unified = load_json(UNIFIED_PATH)
    pyramid = load_json(PYRAMID_PATH)
    relationships = load_json(RELATIONSHIPS_PATH)
    rules = load_json(FRAMEWORK_RULES_PATH)

    integrated_observations = []

    counters = {
        "mitre_attack": {"candidates": 0, "unassigned": 0},
        "cyber_kill_chain": {"candidates": 0, "unassigned": 0},
        "unified_kill_chain": {"candidates": 0, "unassigned": 0},
        "pyramid_of_pain": {"candidates": 0, "unassigned": 0}
    }

    for observation in evidence["observations"]:
        attack_mapping = evaluate_attack_mapping(observation)
        cyber_mapping = evaluate_cyber_kill_chain(observation, rules)
        unified_mapping = evaluate_unified_kill_chain(observation, rules)
        pyramid_mapping = evaluate_pyramid_of_pain(observation, rules)

        mappings = {
            "mitre_attack": attack_mapping,
            "cyber_kill_chain": cyber_mapping,
            "unified_kill_chain": unified_mapping,
            "pyramid_of_pain": pyramid_mapping
        }

        for framework, mapping in mappings.items():
            if mapping.get("status") in ("candidate", "requires_review"):
                counters[framework]["candidates"] += 1
            else:
                counters[framework]["unassigned"] += 1

        integrated_observations.append({
            "rule_id": observation["rule_id"],
            "observation": observation["observation"],
            "timestamp": observation["timestamp"],
            "host": observation["host"],
            "source_document": observation["source_document"],
            "evidence": observation["evidence"],
            "event_context": observation.get("event_context", {}),
            "evidence_status": observation["observation_status"],
            "framework_mappings": mappings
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
        "framework_detection_rules": rules,
        "integration_summary": {
            "observations_processed": len(integrated_observations),
            **counters
        },
        "observations": integrated_observations,
        "scope_note": (
            "Framework assignments are evidence-based candidate "
            "classifications for analyst review. They are not confirmed "
            "detections or proof of malicious activity. Cyber Kill Chain "
            "and Unified Kill Chain assignments are simplified activity "
            "stage candidates. Pyramid of Pain classifications identify "
            "observed indicator types, not validated threat indicators. "
            "Private and local IP addresses are excluded from external "
            "IP indicator classification."
        )
    }

    os.makedirs("results", exist_ok=True)

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print("\n--- Framework Integration Summary ---")
    print("Input events:", report["input_events"])
    print("Evidence observations:", report["evidence_observations"])

    for framework, counts in counters.items():
        print("\n" + framework.replace("_", " ").title() + ":")
        print("Candidates / review:", counts["candidates"])
        print("Unassigned:", counts["unassigned"])

    print("\n[+] Report saved to", OUTPUT_PATH)


if __name__ == "__main__":
    main()
