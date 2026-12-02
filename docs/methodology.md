# PyraChain Research Methodology

## 1. Research aim

PyraChain investigates how host security telemetry can be collected,
normalized and evaluated using evidence-based detection rules.

The central research question is:

How can the quality and contextual relevance of security detection
evidence be evaluated across established cybersecurity frameworks?

## 2. Experimental environment

The initial experimental environment consists of:

- Kali Linux virtual machine
- Elastic Auditbeat
- Elasticsearch
- Kibana
- Python-based PyraChain processing scripts

The environment provides host-level telemetry for controlled evaluation.

## 3. Data collection

Auditbeat collects host activity and forwards events to Elasticsearch.

PyraChain retrieves relevant events through its collector.

The collected telemetry includes process, authentication, file integrity
and network-related observations where available.

## 4. Event normalization

Raw telemetry is transformed into a consistent event structure.

Normalization extracts fields including:

- Timestamp
- Host
- User identity
- Process information
- Command-line information
- Event category and action
- Network addresses and ports
- Source document identifier

Missing information is retained as missing rather than invented.

## 5. Detection evaluation

Normalized events are evaluated against configured detection rules.

Each evaluation records:

- Rule identifier
- Observation type
- Required evidence
- Missing evidence
- Event context
- Evaluation status
- Framework mapping, where justified

An observation is not automatically classified as malicious.

## 6. Evidence assessment

PyraChain distinguishes evidence completeness from detection accuracy.

Evidence completeness measures whether the fields required by a
particular rule are available.

A complete evidence record does not establish that an attack occurred.

Events may be classified as observation_only or requires_context,
depending on the rule and available evidence.

## 7. Controlled experiments

Controlled tests assess whether the evaluation logic behaves as expected.

The current test suite includes:

- Process name present
- Process name missing
- Empty process name
- Network event without process name
- File event with process name
- PC-005: real Auditd command execution telemetry

PC-005 records a benign file-creation command. Its evaluation demonstrates
that command execution can be observed without being classified as an attack.

The controlled test runner evaluates process-presence observations.
It does not independently measure real-world attack detection accuracy.

## 8. Framework integration

PyraChain explores relationships with:

### MITRE ATT&CK
Provides a behavioural taxonomy for describing adversary tactics
and techniques. Mappings require supporting behavioural evidence.

### Cyber Kill Chain
Provides a model for considering stages of an intrusion.

### Unified Kill Chain
Provides a broader view of adversary activity across intrusion stages.

### Pyramid of Pain
Provides a conceptual model for considering the relative difficulty
of changing different types of indicators.

Framework mappings and scores must be supported by documented rules
and evidence. Unsupported mappings should remain unassigned.

## 9. Evaluation limitations

The current results are based primarily on a single virtual machine.

The number of processed events and completed evidence records does
not establish detection accuracy.

Further work is required to measure:

- True positives
- False positives
- True negatives
- False negatives
- Precision
- Recall
- Detection coverage
- Performance across multiple hosts

## 10. Reproducibility

Experiments should record:

- Test identifier
- Test description
- Input event
- Expected observation
- Actual evaluation
- Relevant rule
- Output report

Configuration changes and test results should be preserved so
experiments can be repeated and compared.

## 11. Research integrity

PyraChain aims to avoid overstating detection capability.

Missing evidence must remain visible.
Uncertain classifications must remain uncertain.
Framework mappings must be justified.
Controlled test results must be distinguished from real-world
security effectiveness.
