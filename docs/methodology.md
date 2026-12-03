# PyraChain — Technical Methodology

## 1. Project aim

PyraChain investigates how host security telemetry can be collected, normalized and evaluated using evidence-based observation rules.

The technical objective is to establish a reproducible processing pipeline that assesses evidence completeness, records observed system activity and supports structured analysis using established cybersecurity frameworks.

The current implementation is a technical prototype. It does not claim validated real-world attack detection effectiveness.

## 2. Experimental environment

The initial laboratory environment consists of:

- Kali Linux virtual machine
- Elastic Auditbeat
- Elasticsearch
- Kibana
- Python virtual environment
- PyraChain processing and evaluation scripts

Auditbeat supplies host telemetry, while Elasticsearch provides storage and retrieval.

The current evaluation is primarily based on a single laboratory host.

## 3. Data collection

Auditbeat collects host activity and forwards events to Elasticsearch.

The PyraChain collector retrieves relevant events from Elasticsearch.

The available telemetry includes:

- Process activity
- Network connections
- File integrity activity
- Authentication and session activity
- User and identity activity
- Service lifecycle events
- Security configuration events

The latest recorded normalized dataset contains 15,341 events.

This count describes the dataset used in the current development evaluation, not a fixed or permanent dataset size.

## 4. Event normalization

Raw telemetry is transformed into a consistent event structure.

The normalization process extracts fields including:

- Timestamp
- Host
- Dataset
- Event module
- Event category
- Event action
- User identity
- Process name and executable
- Process command-line information
- Network addresses and ports
- File paths
- Source document identifiers

Missing information is retained as missing rather than invented.

Normalization provides a common structure for subsequent rule evaluation.

## 5. Observation and evidence rules

PyraChain uses JSON-based rules to identify relevant telemetry observations.

The initial observation rules assess process information, including process name and executable availability.

A separate evidence-based rule set contains nine rules:

1. Command execution observed.
2. Network connection observed.
3. File activity observed.
4. Process lifecycle observed.
5. Authentication and session activity observed.
6. Service lifecycle observed.
7. Security configuration activity observed.
8. Program crash observed.
9. System login observed.

Each rule defines event selectors and required evidence fields.

Rule matching establishes that an event meets the configured observation criteria. It does not independently establish malicious behaviour.

## 6. Evidence completeness assessment

The evidence mapping engine evaluates matched events against each rule's required evidence fields.

Each observation records:

- Rule identifier
- Observation type
- Timestamp
- Host
- Source document
- Available required evidence
- Missing evidence fields
- Observation status
- Mapping status
- Reason for classification

The latest recorded evaluation produced:

| Measurement | Result |
|---|---:|
| Input events | 15,341 |
| Rules evaluated | 9 |
| Rule-event observations | 14,691 |
| Complete observations | 14,691 |
| Incomplete observations | 0 |

The observation count represents rule-event associations. A single event may match more than one rule.

Evidence completeness means that the configured required fields are present. It does not establish that the recorded activity is malicious, relevant to an attack or sufficient for a framework mapping.

## 7. Controlled testing

Controlled experiments assess whether the evaluation logic behaves as expected under predefined conditions.

The current test suite contains six test cases:

- Process name and executable present.
- Process name and executable missing.
- Empty process information.
- Network event without process information.
- File event with process information.
- PC-005: real Auditd command execution telemetry.

The multi-rule controlled test runner evaluates two observation rules across six cases, producing twelve evaluations.

The latest recorded result was:

- 12 evaluations passed.
- 0 evaluations failed.

PC-005 records a benign file-creation command. The event demonstrates that command execution can be observed without being treated as proof of an attack.

These results demonstrate expected behaviour against the configured test cases. They do not establish real-world detection accuracy.

## 8. Cybersecurity framework integration

PyraChain incorporates four complementary analytical frameworks.

### 8.1 MITRE ATT&CK

Provides a structured knowledge base for describing adversary tactics and techniques.

Technique assignments require sufficient behavioural evidence and contextual justification.

### 8.2 Cyber Kill Chain

Provides a seven-stage model for organizing intrusion lifecycle activity.

Telemetry observations should only be assigned to stages when the evidence supports the classification.

### 8.3 Unified Kill Chain

Provides a broader lifecycle perspective using the project's simplified ten-phase representation.

The project representation is intended for analytical exploration and should not be interpreted as a complete authoritative reconstruction of every Unified Kill Chain relationship.

### 8.4 Pyramid of Pain

Provides a conceptual model for considering the relative difficulty adversaries face when changing detection indicators.

A Pyramid of Pain level should only be assigned when the observed indicator has been identified and classified appropriately.

### 8.5 Integration policy

The framework integration engine combines evidence observations with the four framework definitions.

The current implementation deliberately leaves individual mappings unassigned.

It does not automatically infer ATT&CK techniques, Kill Chain stages, Unified Kill Chain phases or Pyramid of Pain levels from generic telemetry observations.

Framework relationships are treated as complementary analytical dimensions and remain unvalidated.

## 9. Project validation

The project validator checks the availability and readability of important outputs.

It currently checks:

- Normalized event data.
- Evidence mapping report.
- Framework integration report.
- Controlled test report.
- Mapping validation report.
- Consistency between evidence and integration observation counts.
- Consistency between the integration summary and its observations.

The latest recorded project validation completed with all checks passing.

These checks establish file integrity and internal consistency, not detection effectiveness.

## 10. Reproducibility

The processing pipeline is implemented as separate Python scripts.

The main workflow is:

1. Collect telemetry.
2. Normalize events.
3. Execute controlled tests.
4. Generate evidence observations.
5. Integrate framework definitions.
6. Validate project outputs.

The project uses JSON and JSONL files for rules, mappings, normalized events and reports.

Git provides version control for source code and configuration.

Local telemetry and generated results are excluded from the repository.

## 11. Evaluation limitations

The current prototype has several limitations:

- Evaluation is primarily based on one Kali Linux virtual machine.
- The dataset represents one development environment and collection period.
- Controlled tests do not establish real-world attack detection accuracy.
- The ATT&CK reference set is limited.
- Individual framework mappings are not yet validated.
- Framework integration currently combines definitions and observations rather than performing contextual adversary-behaviour inference.
- Multi-host testing has not been established.
- Detection coverage, false-positive rates and operational performance require further evaluation.

## 12. Future technical development

Potential extensions include:

- Reproducible attack simulation.
- Expanded positive and negative test scenarios.
- Context-aware ATT&CK mapping.
- Evidence-based Kill Chain correlation.
- Indicator classification and Pyramid of Pain scoring.
- Detection coverage measurement.
- Multi-host experimentation.
- Comparative detection evaluation.

## 13. Research integrity

PyraChain aims to maintain a clear distinction between observed telemetry, evidence completeness, behavioural interpretation and confirmed malicious activity.

Missing evidence must remain visible.

Uncertain classifications must remain uncertain.

Framework mappings must be justified.

Controlled test results must not be presented as proof of real-world detection effectiveness.

The project is intended as a practical cybersecurity engineering and research prototype whose capabilities can be extended and validated through future experimentation.
