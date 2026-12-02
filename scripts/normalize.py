
import json
from elasticsearch.helpers import scan

from collector import load_config, connect_elasticsearch


EVENTS_OUTPUT = "results/normalized_events.jsonl"


def safe_get(data, *keys):
    """Safely retrieve nested dictionary values."""
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)

    return data


def extract_user(event):
    """
    Extract identity from available ECS and Auditd fields.
    Return both the username and its original source.
    """

    candidates = [
        ("user.name", safe_get(event, "user", "name")),
        ("user.effective.name", safe_get(event, "user", "effective", "name")),
        ("user.audit.name", safe_get(event, "user", "audit", "name")),
        ("auditd.data.acct", safe_get(event, "auditd", "data", "acct")),
    ]

    related_users = safe_get(event, "related", "user")

    if isinstance(related_users, list) and related_users:
        candidates.append(("related.user", related_users[0]))

    for source, value in candidates:
        if value is not None and str(value).strip():
            return str(value), source

    return None, None


def normalize_event(event, source_index, document_id):
    """Convert an Elasticsearch event into PyraChain's standard format."""

    event_data = event.get("event") or {}
    process = event.get("process") or {}
    auditd = event.get("auditd") or {}

    auditd_data = auditd.get("data") or {}
    auditd_summary = auditd.get("summary") or {}
    auditd_object = auditd_summary.get("object") or {}

    user_name, user_source = extract_user(event)

    user_id = (
        safe_get(event, "user", "id")
        or safe_get(event, "user", "effective", "id")
        or safe_get(event, "user", "audit", "id")
    )

    command = (
        process.get("command_line")
        or auditd_data.get("cmd")
        or auditd_object.get("primary")
    )

    return {
        # Event identification
        "timestamp": event.get("@timestamp"),
        "host": safe_get(event, "host", "name"),

        # Event classification
        "dataset": event_data.get("dataset"),
        "event_module": event_data.get("module"),
        "event_category": event_data.get("category"),
        "event_action": event_data.get("action"),
        "event_outcome": event_data.get("outcome"),
        "event_kind": event_data.get("kind"),
        "event_type": event_data.get("type"),

        # Process information
        "process": process.get("name"),
        "process_executable": process.get("executable"),
        "process_working_directory": process.get("working_directory"),
        "pid": process.get("pid"),
        "process_command_line": command,

        # Auditd information
        "auditd_message_type": auditd.get("message_type"),
        "auditd_command": auditd_data.get("cmd"),
        "auditd_summary_command": auditd_object.get("primary"),
        "auditd_result": auditd.get("result"),
        "auditd_terminal": auditd_data.get("terminal"),
        "auditd_session": auditd.get("session"),

        # User identity and provenance
        "user": user_name,
        "user_id": user_id,
        "user_source": user_source,

        # Network information
        "source_ip": safe_get(event, "source", "ip"),
        "destination_ip": safe_get(event, "destination", "ip"),
        "destination_port": safe_get(event, "destination", "port"),

        # File information
        "file_path": safe_get(event, "file", "path"),

        # Original event reference
        "source_index": source_index,
        "document_id": document_id
    }


def main():
    print("--- PyraChain Normalization Engine ---")

    config = load_config()
    client = connect_elasticsearch(config)

    if not client.ping():
        raise RuntimeError("Elasticsearch connection failed.")

    index_pattern = config["elasticsearch"]["index"]

    count = 0
    command_count = 0
    auditd_count = 0
    user_count = 0
    user_sources = {}

    print("[+] Starting full event retrieval...")

    events = scan(
        client,
        index=index_pattern,
        query={"query": {"match_all": {}}},
        size=500,
        scroll="2m"
    )

    with open(EVENTS_OUTPUT, "w", encoding="utf-8") as output_file:

        for hit in events:
            event = hit["_source"]

            normalized = normalize_event(
                event,
                hit["_index"],
                hit["_id"]
            )

            output_file.write(
                json.dumps(normalized) + "\n"
            )

            count += 1

            if normalized.get("auditd_command"):
                command_count += 1

            if normalized.get("auditd_message_type"):
                auditd_count += 1

            if normalized.get("user"):
                user_count += 1
                source = normalized["user_source"]
                user_sources[source] = user_sources.get(source, 0) + 1

            if count % 500 == 0:
                print(f"[+] Processed {count} events.")

    print("\n--- Normalization Summary ---")
    print(f"Total normalized events: {count}")
    print(f"Events with Auditd commands: {command_count}")
    print(f"Events with Auditd message types: {auditd_count}")
    print(f"Events with user identity: {user_count}")

    print("\nUser identity sources:")
    for source, source_count in sorted(user_sources.items()):
        print(f"  {source}: {source_count}")

    print(f"\n[+] Saved to {EVENTS_OUTPUT}")


if __name__ == "__main__":
    main()
