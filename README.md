# PyraChain
### Evidence-Based Cybersecurity Detection Evaluation Framework

PyraChain is a cybersecurity engineering and research prototype for collecting, normalizing, evaluating and analysing host security telemetry.

It investigates how the quality, completeness and contextual relevance of detection evidence can support structured cybersecurity analysis across four established frameworks.

**Project status:** Working research prototype. Detection effectiveness and framework mappings require further empirical validation.

## 1. Project objectives

- Collect host telemetry using Elastic Auditbeat.
- Retrieve security events from Elasticsearch.
- Normalize events into a consistent structure.
- Evaluate telemetry using configurable observation and evidence rules.
- Assess evidence completeness and identify missing fields.
- Execute controlled positive and negative tests.
- Integrate evidence observations with cybersecurity frameworks.
- Experiment with SSH authentication monitoring and threshold-based detection.
- Generate structured reports for analysis and reproducibility.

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
Observation and Evidence Rules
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
Structured Reports
```

The pipeline also includes a separate SSH authentication detection component.

## 3. Integrated cybersecurity frameworks

| Framework | Analytical purpose |
|---|---|
| MITRE ATT&CK | Describe adversary tactics and techniques |
| Cyber Kill Chain | Organize intrusion lifecycle stages |
| Unified Kill Chain | Analyse broader intrusion lifecycle phases |
| Pyramid of Pain | Classify indicator types by relative resilience |

Framework mappings are conservative candidate classifications. Assignments require analyst review and do not independently establish malicious activity.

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
├── experiments/
├── mapping/
├── results/
├── rules/
├── scripts/
├── tests/
├── requirements.txt
└── README.md
```

Generated reports, local telemetry and environment-specific files are excluded from Git.

## 6. Main processing components

| Component | Purpose |
|---|---|
| `collector.py` | Retrieves telemetry from Elasticsearch |
| `normalize.py` | Normalizes collected events |
| `evidence_mapping_engine.py` | Evaluates evidence-based rules |
| `framework_integration_engine.py` | Produces candidate framework classifications |
| `project_validator.py` | Checks report integrity and consistency |
| `run_pipeline.py` | Coordinates the main processing stages |
| SSH brute-force detector | Evaluates failed SSH authentication patterns |

## 7. Running the pipeline

Activate the Python environment:

```bash
cd ~/pyrachain
source .venv/bin/activate
```

Configure the Elasticsearch password locally using the `ES_PASSWORD` environment variable. Do not commit credentials or place them in project files.

Run the complete pipeline:

```bash
python scripts/run_pipeline.py
```

The Elasticsearch service must be running, and the required credentials and configuration must be available.

## 8. Latest pipeline validation

The latest successful full pipeline run produced:

| Measurement | Result |
|---|---:|
| Normalized telemetry events | 27,397 |
| Evidence mapping rules | 9 |
| Evidence observations | 26,294 |
| Complete evidence observations | 26,294 |
| Incomplete evidence observations | 0 |
| Controlled test cases | 6 |
| Controlled test evaluations | 12 |
| Controlled test evaluations passed | 12 |
| Controlled test evaluations failed | 0 |
| Frameworks integrated | 4 |
| Pipeline stages passed | 8 |

The evidence observations represent rule-event associations, not necessarily unique events.

These results demonstrate successful execution against the configured laboratory data. They do not establish real-world detection accuracy.

## 9. SSH brute-force detection experiment

PyraChain includes an experimental SSH authentication detector using a threshold-based approach.

The configured rule identifies five failed authentication attempts from the same source IP within a five-minute window.

The controlled synthetic experiment demonstrated:

- Five failures within the configured window generated a suspected brute-force alert.
- Four failures did not generate an alert.
- Failures spread beyond the configured window did not generate an alert.
- Seven automated unit tests passed.

The live laboratory baseline contained three SSH authentication events, including one failure. No alert was generated.

The synthetic experiment demonstrates expected rule behaviour, not detection performance against real-world attacks. Alerts require analyst review and are not proof of malicious activity.

## 10. Evidence and detection philosophy

PyraChain distinguishes between:

- Telemetry observation
- Evidence completeness
- Activity requiring additional context
- Candidate framework classification
- Confirmed malicious activity

An event containing all required evidence fields is not automatically malicious.

For example, benign command execution may be retained as an observation without being classified as a confirmed attack.

Similarly, a network connection alone does not establish command and control activity.

Unsupported framework assignments remain unassigned rather than being inferred without sufficient evidence.

## 11. Research limitations

- The primary laboratory environment is a single Kali Linux virtual machine.
- Controlled tests do not establish real-world detection effectiveness.
- The ATT&CK reference and detection rule coverage remain limited.
- Framework assignments are candidate classifications requiring further validation.
- Framework relationships are represented in the reporting architecture but are not yet a complete automated correlation model.
- The SSH detector uses a simple threshold heuristic.
- The synthetic SSH dataset is small and does not represent a real attack campaign.
- Precision, recall, false-positive rates and true-positive rates have not been established.
- Multi-host testing and broader attack simulation remain future work.
- Production deployment has not been established.

## 12. Future research

Potential extensions include:

- Reproducible attack simulation across additional techniques.
- Expanded positive and negative test scenarios.
- Context-aware MITRE ATT&CK mapping.
- Evidence-based Kill Chain correlation.
- Further Pyramid of Pain classification and scoring.
- Detection coverage and effectiveness measurement.
- Comparative experiments using representative datasets.
- Multi-host experimentation.

## 13. Project purpose

PyraChain is developed as a cybersecurity portfolio and research prototype demonstrating practical security telemetry engineering, evidence evaluation, controlled testing, detection experimentation and structured cybersecurity framework integration.

It provides a foundation for further empirical research into evidence quality and the evaluation of security detection systems.
