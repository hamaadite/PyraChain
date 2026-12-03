# Controlled Experiment 001: File Activity Detection

## Objective
Verify whether PyraChain can collect and classify a controlled
file creation event using Auditbeat telemetry.

## Environment
- Operating system: Kali Linux
- Telemetry: Auditbeat
- Storage and search: Elasticsearch
- Analysis: PyraChain Python pipeline
- Monitored directory: /var/lib/pyrachain-test

## Test activity
A benign test file was created:

/var/lib/pyrachain-test/test-002.txt

The file contained a controlled marker:

PYRACHAIN-TEST-002

## Observed telemetry
Auditbeat recorded a file integrity event.

- Event module: file_integrity
- Event dataset: file
- Event category: file
- Event type: creation
- Event action: created

## PyraChain evaluation
The evidence mapping engine classified the observation as:

file_activity_observed

The mapping status was:

requires_context

No MITRE ATT&CK technique was assigned to the file event.

This is intentional: file creation alone does not establish
malicious activity.

## Framework integration
The framework integration engine excludes the known controlled
PyraChain echo test from its interpreter-execution candidate logic.

Other interpreter execution patterns may be classified as
candidates requiring analyst review.

## Limitations
- This experiment tests benign file creation, not malicious activity.
- The interpreter mapping is heuristic.
- Candidate mappings are not confirmed detections.
- The test-specific exclusion is not a general benign-command classifier.
- Detection performance has not yet been established using
  validated true-positive and false-positive datasets.
