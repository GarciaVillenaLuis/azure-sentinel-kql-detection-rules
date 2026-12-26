# Microsoft Sentinel KQL Detections

[![CI](https://github.com/GarciaVillenaLuis/azure-sentinel-kql-detection-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/azure-sentinel-kql-detection-rules/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Four commented detections, mapped to MITRE ATT&CK, with a local simulator to test them before deployment.

A small, readable set of Microsoft Sentinel KQL detection rules — Entra ID
brute force, RBAC privilege escalation, defense evasion and Key Vault
exfiltration themes — each commented and mapped to MITRE ATT&CK, plus a Python
linter/simulator that validates the queries and replays them against sample
logs locally.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/azure-sentinel-kql-detection-rules.git
cd azure-sentinel-kql-detection-rules
python3 sentinel_kql_engine.py --list-rules
python3 sentinel_kql_engine.py --validate-all
python3 sentinel_kql_engine.py --simulate SEC-AZ-001
```

## How it works

- `rules/` / `detections/` — the KQL queries; `sentinel_kql_engine.py` —
  validation, simulation against sample logs and reporting; tests cover the
  engine and rule metadata.

## Limitations — read before relying on it

- Four detections, **not a production rulepack**: they have not been tuned
  against a live Sentinel workspace, and false-positive behaviour will depend
  on your tenant's logs. Tune thresholds before alerting on them.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
