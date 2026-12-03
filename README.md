# PyraChain
### Evidence-Based Cybersecurity Detection Evaluation Framework

PyraChain is a practical cybersecurity engineering and research prototype for collecting, normalizing, evaluating and analyzing host security telemetry.

It focuses on the quality, completeness and contextual relevance of detection evidence, with an architecture designed to integrate four established cybersecurity frameworks.

**Project status:** Working technical prototype — detection effectiveness and framework mappings require further validation.

## 1. Project objectives

- Collect host telemetry using Elastic Auditbeat.
- Retrieve security events from Elasticsearch.
- Normalize events into a consistent structure.
- Evaluate telemetry using configurable observation and evidence rules.
- Assess evidence completeness and identify missing fields.
- Execute controlled positive and negative tests.
- Integrate evidence observations with established cybersecurity frameworks.
- Generate structured JSON reports for analysis and reproducibility.

## 2. Architecture

```text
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
Observation and Detection Rules
    |
    v
Evidence Mapping Engine
    |
    v
Framework Integration Engine
    |
    v
Project Validation
    |
    v
Structured JSON Reports
```

## 3. Integrated cybersecurity frameworks

| Framework | Analytical purpose |
|---|---|
| MITRE ATT&CK | Describe adversary behaviour |
| Cyber Kill Chain | Organize intrusion lifecycle stages |
| Unified Kill Chain | Provide a broader lifecycle perspective |
| Pyramid of Pain | Describe indicator resilience |

Framework definitions are integrated into the reporting architecture. Individual observation-to-framework mappings remain unassigned until sufficient supporting evidence and validation are available.

## 4. Technology stack

- Python
- Kali Linux
- Elasticsearch
- Kibana
- Elastic Auditbeat
- JSON-based rules and mappings
- Git and GitHub

## 5. Project structure

```text
pyrachain/
├── config/
├── docs/
│   └── methodology.md
├── experiments/
├── mapping/
├── results/
├── rules/
├── scripts/
├── requirements.txt
└── README.md
```

Generated results and local telemetry are excluded from Git through `.gitignore`.

## 6. Main processing components

| Component | Purpose |
|---|---|
| `collector.py` | Retrieves telemetry from Elasticsearch |
| `normalize.py` | Normalizes collected events |
| `evidence_engine.py` | Evaluates basic observation rules |
| `controlled_test_runner.py` | Executes controlled rule tests |
| `evidence_mapping_engine.py` | Evaluates nine evidence-based rules |
| `framework_integration_engine.py` | Combines evidence observations with framework definitions |
| `project_validator.py` | Checks report integrity and consistency |

## 7. Running the pipeline

Activate the Python environment:

```bash
cd ~/pyrachain
source .venv/bin/activate
```

Collect telemetry:

```bash
python scripts/collector.py
```

Normalize events:

```bash
python scripts/normalize.py
```

Run controlled tests:

```bash
python scripts/controlled_test_runner.py
```

Generate evidence observations:

```bash
python scripts/evidence_mapping_engine.py
```

Generate the integrated framework report:

```bash
python scripts/framework_integration_engine.py
```

Validate project outputs:

```bash
python scripts/project_validator.py
```

The Elasticsearch service must be running and its credentials must be configured locally before collection.

## 8. Current development results

The latest recorded development environment produced:

| Measurement | Result |
|---|---:|
| Normalized telemetry events | 15,341 |
| Evidence rules evaluated | 9 |
| Evidence observations generated | 14,691 |
| Complete evidence observations | 14,691 |
| Incomplete evidence observations | 0 |
| Controlled test cases | 6 |
| Controlled test evaluations passed | 12 |
| Controlled test evaluations failed | 0 |
| Framework definitions integrated | 4 |
| Project validation | Passed |

The 14,691 observations represent rule-event associations, not necessarily unique events.

The controlled test results demonstrate expected behaviour under the configured test cases. They do not establish real-world attack detection accuracy.

## 9. Evidence and detection philosophy

PyraChain distinguishes between:

- Telemetry observation
- Evidence completeness
- Activity requiring additional context
- Confirmed malicious activity

An event containing all required evidence fields is not automatically malicious.

For example, PC-005 recorded a benign command execution event. The system retained it as an observation rather than treating command execution alone as proof of an attack.

Likewise, a network connection does not automatically establish command and control activity.

Unsupported MITRE ATT&CK, Kill Chain and Pyramid of Pain mappings remain unassigned.

## 10. Current limitations

- The primary laboratory environment is a single Kali Linux virtual machine.
- Controlled tests do not establish real-world detection effectiveness.
- The current ATT&CK reference set is limited.
- Individual framework mappings have not yet been validated.
- The current integration engine combines framework definitions and evidence observations but does not automatically infer adversary behaviour.
- Multi-host testing and broader attack simulation remain future work.
- Production deployment has not been established.

## 11. Future development

Potential extensions include:

- Reproducible attack simulation.
- Expanded positive and negative test scenarios.
- Context-aware ATT&CK mapping.
- Evidence-based Kill Chain correlation.
- Indicator classification and Pyramid of Pain scoring.
- Detection coverage measurement.
- Comparative detection evaluation.
- Multi-host experimentation.

## 12. Project purpose

PyraChain is developed as a cybersecurity portfolio and research prototype demonstrating practical security telemetry engineering, evidence evaluation, controlled testing and structured cybersecurity framework integration.
