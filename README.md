# PyraChain
### Evidence-Based Cybersecurity Detection Evaluation Framework

PyraChain is a practical cybersecurity research project designed to collect,
normalize, evaluate and analyze security telemetry.

Its objective is to assess detection evidence and relate observed behaviour
to established cybersecurity frameworks.

## 1. Project objectives

- Collect host telemetry using Elastic Auditbeat.
- Normalize events into a consistent structure.
- Evaluate telemetry against detection rules.
- Assess evidence completeness.
- Identify telemetry coverage gaps.
- Explore relationships with MITRE ATT&CK.
- Incorporate the Cyber Kill Chain and Unified Kill Chain.
- Evaluate detection characteristics using the Pyramid of Pain.

## 2. Architecture

The current pipeline follows this workflow:

Auditbeat
    |
    v
Elasticsearch
    |
    v
PyraChain Collector
    |
    v
Event Normalization
    |
    v
Detection Engine
    |
    v
Evidence Evaluation
    |
    v
Framework Mapping and Analysis
    |
    v
JSON Research Reports

## 3. Technology stack

- Python
- Kali Linux
- Elasticsearch
- Kibana
- Elastic Auditbeat
- JSON-based detection rules
- MITRE ATT&CK
- Cyber Kill Chain
- Unified Kill Chain
- Pyramid of Pain

## 4. Project structure

pyrachain/
├── config/
├── docs/
├── experiments/
├── mapping/
├── results/
├── rules/
├── scripts/
├── requirements.txt
└── README.md

## 5. Running the pipeline

Activate the Python environment:

    cd ~/pyrachain
    source .venv/bin/activate

Collect telemetry:

    python scripts/collector.py

Normalize events:

    python scripts/normalize.py

Run detection evaluation:

    python scripts/detection_engine.py

Run controlled tests:

    python scripts/controlled_test_runner.py

## 6. Current validation results

The current development environment has demonstrated:

- Successful Auditbeat telemetry collection.
- Successful Elasticsearch ingestion.
- Normalization of 15,027 events in the latest recorded run.
- Extraction of Auditd command execution events.
- Nine detection rules evaluated by the detection engine.
- Six controlled tests passed, zero failed.
- Fourteen JSON reports passed syntax validation.
- PC-005 successfully captured and evaluated as an observation.

These are development results, not a claim of production detection accuracy.

## 7. Evidence and detection philosophy

PyraChain distinguishes between:

- Telemetry observed.
- Evidence completeness.
- Behaviour requiring additional context.
- Confirmed malicious activity.

An event containing complete evidence is not automatically malicious.

For example, PC-005 recorded a benign command execution.
The detection engine classified it as observation_only because
command execution alone does not establish malicious activity.

ATT&CK mappings should only be assigned when sufficient behavioural
evidence supports the mapping.

## 8. Limitations

- Current testing is primarily conducted in a single Kali Linux lab.
- Controlled synthetic tests do not establish real-world detection accuracy.
- Detection coverage and false-positive rates require further validation.
- Framework relationships require continued review.
- Production deployment and multi-host testing remain future work.

## 9. Research direction

Future development aims to improve:

- Reproducible attack simulation.
- Positive and negative detection testing.
- Detection coverage measurement.
- Evidence quality scoring.
- Kill Chain stage correlation.
- Pyramid of Pain scoring.
- Comparative detection evaluation.

## 10. Project purpose

PyraChain is developed as a cybersecurity portfolio and research
prototype demonstrating practical security telemetry analysis,
detection engineering and evidence-based evaluation.
