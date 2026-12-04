
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path


OUTPUT_FILE = Path("results/ssh_auth_events.jsonl")

AUTH_PATTERN = re.compile(
    r"^(Accepted|Failed)\s+"
    r"(password|publickey|keyboard-interactive(?:/pam)?)\s+"
    r"for\s+(?:invalid user\s+)?(\S+)\s+"
    r"from\s+(\S+)\s+port\s+(\d+)"
)


def parse_timestamp(value):
    """Convert journald microseconds to an ISO-8601 UTC timestamp."""
    if not value:
        return None

    timestamp = int(value) / 1_000_000

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc
    ).isoformat().replace("+00:00", "Z")


def main():
    print("--- PyraChain SSH Journal Collector ---")

    command = [
        "sudo",
        "journalctl",
        "-u", "ssh.service",
        "--since", "24 hours ago",
        "--output=json",
        "--no-pager"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    collected = 0
    successes = 0
    failures = 0

    with OUTPUT_FILE.open("w", encoding="utf-8") as output:
        for line in result.stdout.splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            message = record.get("MESSAGE", "")
            match = AUTH_PATTERN.search(message)

            # Ignore PAM diagnostics and connection-close messages.
            if not match:
                continue

            status, method, username, source_ip, source_port = (
                match.groups()
            )

            outcome = (
                "success" if status == "Accepted" else "failure"
            )

            event = {
                "timestamp": parse_timestamp(
                    record.get("__REALTIME_TIMESTAMP")
                ),
                "host": record.get("_HOSTNAME"),
                "event_module": "sshd",
                "event_dataset": "ssh_authentication",
                "event_category": ["authentication"],
                "event_action": "ssh_authentication",
                "event_outcome": outcome,
                "username": username,
                "source_ip": source_ip,
                "source_port": int(source_port),
                "authentication_method": method,
                "message": message,
                "systemd_unit": record.get("_SYSTEMD_UNIT"),
                "source": "journald"
            }

            output.write(json.dumps(event) + "\n")

            collected += 1

            if outcome == "success":
                successes += 1
            else:
                failures += 1

    print(f"[+] Authentication events collected: {collected}")
    print(f"[+] Successful authentications: {successes}")
    print(f"[+] Failed authentications: {failures}")
    print(f"[+] Saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
