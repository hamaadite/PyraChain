
import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


DEFAULT_INPUT = Path("results/ssh_auth_events.jsonl")
DEFAULT_OUTPUT = Path("results/bruteforce_detection_report.json")


def parse_timestamp(value):
    """Parse an ISO-8601 timestamp into a timezone-aware datetime."""
    if not value:
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed
    except (ValueError, TypeError):
        return None


def load_events(path):
    """Load SSH authentication events from JSONL."""
    events = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f"[!] Skipping invalid JSON on line {line_number}")
                continue

            events.append(event)

    return events


def detect_bruteforce(events, threshold=5, window_minutes=5):
    """Identify repeated failed SSH authentications by source IP."""

    failures_by_ip = defaultdict(list)

    for event in events:
        if event.get("event_outcome") != "failure":
            continue

        source_ip = event.get("source_ip")
        timestamp = parse_timestamp(event.get("timestamp"))

        # Do not group events with missing identity or timestamp.
        if not source_ip or not timestamp:
            continue

        failures_by_ip[source_ip].append({
            "timestamp": timestamp,
            "username": event.get("username") or "unknown",
            "message": event.get("message")
        })

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, failures in failures_by_ip.items():
        failures.sort(key=lambda item: item["timestamp"])

        recent = deque()
        alert_active = False

        for failure in failures:
            current_time = failure["timestamp"]

            while recent and current_time - recent[0]["timestamp"] > window:
                recent.popleft()

            recent.append(failure)

            if len(recent) >= threshold and not alert_active:
                evidence = list(recent)

                alerts.append({
                    "alert_type": "brute_force_suspected",
                    "status": "requires_review",
                    "severity": "high",
                    "source_ip": source_ip,
                    "failed_attempts": len(evidence),
                    "threshold": threshold,
                    "window_minutes": window_minutes,
                    "first_seen": evidence[0]["timestamp"].isoformat(),
                    "last_seen": evidence[-1]["timestamp"].isoformat(),
                    "target_usernames": sorted({
                        item["username"] for item in evidence
                    }),
                    "evidence": [
                        {
                            "timestamp": item["timestamp"].isoformat(),
                            "username": item["username"],
                            "message": item["message"]
                        }
                        for item in evidence
                    ],
                    "reason": (
                        f"{len(evidence)} failed SSH authentications "
                        f"from {source_ip} within {window_minutes} minutes."
                    )
                })

                alert_active = True

            elif len(recent) < threshold:
                alert_active = False

    return alerts


def main():
    parser = argparse.ArgumentParser(
        description="PyraChain SSH brute-force detection engine"
    )

    parser.add_argument(
        "--input",
        default=str(DEFAULT_INPUT),
        help="Input SSH authentication JSONL file"
    )

    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="Output JSON report"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts required to trigger an alert"
    )

    parser.add_argument(
        "--window-minutes",
        type=int,
        default=5,
        help="Detection time window in minutes"
    )

    args = parser.parse_args()

    if args.threshold < 2 or args.window_minutes < 1:
        parser.error("Threshold must be at least 2 and window at least 1 minute.")

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    events = load_events(input_path)

    alerts = detect_bruteforce(
        events,
        threshold=args.threshold,
        window_minutes=args.window_minutes
    )

    failed_count = sum(
        1 for event in events
        if event.get("event_outcome") == "failure"
    )

    report = {
        "engine": "PyraChain SSH Brute-Force Detector",
        "events_analyzed": len(events),
        "failed_authentication_events": failed_count,
        "threshold": args.threshold,
        "window_minutes": args.window_minutes,
        "alerts_generated": len(alerts),
        "alerts": alerts,
        "evaluation_note": (
            "Alerts indicate suspected brute-force activity and require "
            "analyst review. They are not proof of malicious activity."
        )
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("--- PyraChain Brute-Force Detection ---")
    print(f"[+] Events analyzed: {len(events)}")
    print(f"[+] Failed authentications: {failed_count}")
    print(f"[+] Alerts generated: {len(alerts)}")
    print(f"[+] Report saved to: {output_path}")

    for alert in alerts:
        print("\n[!] SUSPECTED BRUTE-FORCE ACTIVITY")
        print(f"    Source IP: {alert['source_ip']}")
        print(f"    Failed attempts: {alert['failed_attempts']}")
        print(f"    Usernames: {alert['target_usernames']}")
        print(f"    Status: {alert['status']}")


if __name__ == "__main__":
    main()

