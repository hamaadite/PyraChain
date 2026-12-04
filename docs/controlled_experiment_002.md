# Controlled Experiment 002: SSH Brute-Force Detection

## 1. Objective

Evaluate whether PyraChain can collect SSH authentication events, identify repeated failed authentication attempts within a defined time window, and generate a reviewable brute-force alert.

The experiment evaluates both real local authentication telemetry and controlled synthetic test data.

## 2. Environment

- Operating system: Kali Linux
- SSH service: OpenSSH
- SSH logging: systemd journal (`journald`)
- Authentication event collection: PyraChain SSH Journal Collector
- Detection: PyraChain SSH Brute-Force Detector
- Analysis: Python
- Test framework: Python `unittest`

SSH was restricted to localhost:

- `127.0.0.1`
- `::1`

No external SSH exposure was required for this experiment.

## 3. Detection Logic

The detector groups failed SSH authentication events by source IP address.

Detection configuration:

- Failure threshold: 5 attempts
- Time window: 5 minutes
- Alert type: `brute_force_suspected`
- Alert status: `requires_review`
- Severity: `high`

Successful authentications are not counted as failures.

Events with missing source IP addresses or timestamps are ignored.

## 4. Real Telemetry Collection

The SSH journal collector extracted three authentication events:

| Outcome | Events |
|---|---:|
| Successful authentication | 2 |
| Failed authentication | 1 |
| Total | 3 |

The failed authentication was generated using a deliberately invalid local test username.

All observed connections originated from `127.0.0.1`.

The collector saved the extracted events to:

`results/ssh_auth_events.jsonl`

## 5. Live Baseline Evaluation

The detector processed the collected authentication events.

Results:

- Events analyzed: 3
- Failed authentication events: 1
- Detection threshold: 5
- Alerts generated: 0

This was the expected result. A single failed authentication attempt did not meet the configured brute-force threshold.

Report:

`results/bruteforce_detection_report.json`

## 6. Synthetic Detection Validation

A separate controlled synthetic dataset was used to test threshold behaviour.

Dataset:

`experiments/ssh_bruteforce_test.jsonl`

The dataset contained 14 synthetic authentication records.

Test scenarios:

| Scenario | Expected result |
|---|---|
| 5 failures within 5 minutes | Alert |
| 4 failures within 5 minutes | No alert |
| 5 failures spread beyond 5 minutes | No alert |

The detector generated one alert for the synthetic source `198.51.100.10`, which had five failed authentication events within five minutes.

The other two source IP scenarios did not trigger alerts.

Results were saved to:

`results/bruteforce_synthetic_test_report.json`

The synthetic dataset uses documentation-only IP addresses and does not represent real external systems.

## 7. Automated Unit Testing

The detector was tested using Python's `unittest` framework.

Command:

`python -m unittest discover -s tests -v`

Seven tests passed:

1. Five failures within the detection window trigger an alert.
2. Four failures do not trigger an alert.
3. Failures outside the time window do not trigger an alert.
4. Successful logins are ignored.
5. Events with missing source IP addresses are ignored.
6. Events with missing timestamps are ignored.
7. Failures from different IP addresses are not combined.

Result: 7 tests passed, 0 failures.

## 8. Pipeline Integration

The SSH brute-force detector was added as the eighth stage of the PyraChain pipeline.

The full pipeline completed successfully.

The detector processes the previously collected SSH event file:

`results/ssh_auth_events.jsonl`

The journal collector is a separate operation and must be run to refresh this input before a new detection run.

## 9. Interpretation

The experiment demonstrates that PyraChain can:

- Extract SSH authentication events from the local system journal.
- Distinguish successful and failed authentication outcomes.
- Group failed attempts by source IP.
- Apply a configurable threshold and time window.
- Generate a structured alert when the threshold is met.
- Avoid alerting on the tested below-threshold baseline.

An alert represents suspected brute-force activity and requires analyst review. It does not establish malicious intent.

## 10. Limitations

- Only one real failed authentication event was observed in the live baseline.
- The threshold was validated primarily with synthetic data.
- The synthetic dataset is small and hand-crafted.
- No real brute-force campaign was conducted.
- No true-positive rate, false-positive rate, precision, or recall has been established.
- The current detector focuses on SSH authentication events.
- The five-attempt threshold is a heuristic and may require tuning for different environments.
- Source IP alone may not reliably identify an individual attacker.
- The collector and detector are separate pipeline operations.

## 11. Conclusion

Controlled Experiment 002 demonstrates successful SSH authentication telemetry collection and initial threshold-based brute-force detection within PyraChain.

The live baseline behaved as expected, the synthetic threshold scenarios produced the expected results, and all seven automated unit tests passed.

Further evaluation using larger, representative datasets is required before making claims about real-world detection accuracy.


