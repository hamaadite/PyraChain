
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from bruteforce_detector import detect_bruteforce


class BruteForceDetectorTests(unittest.TestCase):

    def make_event(self, minutes, source_ip="192.0.2.10",
                   outcome="failure", include_timestamp=True):
        timestamp = datetime(
            2026, 12, 3, 12, 0, tzinfo=timezone.utc
        ) + timedelta(minutes=minutes)

        event = {
            "event_outcome": outcome,
            "source_ip": source_ip,
            "username": "admin"
        }

        if include_timestamp:
            event["timestamp"] = timestamp.isoformat()

        return event

    def test_five_failures_trigger_alert(self):
        events = [self.make_event(i) for i in range(5)]
        alerts = detect_bruteforce(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_attempts"], 5)

    def test_four_failures_do_not_trigger_alert(self):
        events = [self.make_event(i) for i in range(4)]
        self.assertEqual(detect_bruteforce(events), [])

    def test_failures_outside_window_do_not_trigger_alert(self):
        events = [self.make_event(i * 6) for i in range(5)]
        self.assertEqual(detect_bruteforce(events), [])

    def test_successful_logins_are_ignored(self):
        events = [
            self.make_event(i, outcome="success")
            for i in range(5)
        ]
        self.assertEqual(detect_bruteforce(events), [])

    def test_missing_source_ip_is_ignored(self):
        events = [
            self.make_event(i, source_ip=None)
            for i in range(5)
        ]
        self.assertEqual(detect_bruteforce(events), [])

    def test_missing_timestamp_is_ignored(self):
        events = [
            self.make_event(i, include_timestamp=False)
            for i in range(5)
        ]
        self.assertEqual(detect_bruteforce(events), [])

    def test_different_ips_are_not_combined(self):
        events = []
        for i in range(3):
            events.append(self.make_event(i, source_ip="192.0.2.10"))
            events.append(self.make_event(i, source_ip="192.0.2.20"))

        self.assertEqual(detect_bruteforce(events), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

