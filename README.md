<div align="center">

# OCPP 1.6 EV Charging Security Lab

**Attack simulation · Network intrusion detection · SIEM correlation · Machine learning · Digital forensics**

![OCPP](https://img.shields.io/badge/OCPP-1.6-2563EB)
![Python](https://img.shields.io/badge/Python-Security%20Analytics-3776AB)
![Monitoring](https://img.shields.io/badge/Detection-Suricata%20%2B%20Wazuh-0F766E)
![Status](https://img.shields.io/badge/Status-Research%20Prototype-F59E0B)

*A controlled, isolated laboratory for investigating the security of EV charging infrastructure.*

</div>

## At a glance

This project investigates attacks against an **OCPP 1.6** electric-vehicle charging environment and traces their effects through network traffic, central-system behavior, intrusion-detection alerts, machine-learning outputs, and forensic evidence.

**What I implemented:**
- A three-VM EV charging security lab with an SAP e-Mobility station simulator and SteVe CSMS.
- Controlled charging-station impersonation (A4) experiments and evidence reconstruction.
- Suricata detection rules with Wazuh SIEM correlation.
- A dual-layer flow-based detector using **Random Forest** (known-pattern classification) and **Isolation Forest** (anomaly detection).
- Repeatable evaluation scripts producing confusion matrices and classification metrics.

> **Scope:** Educational security research performed only inside an authorized, isolated virtual network. This is a research prototype, not a production-ready EV charging security appliance.

## Architecture

```mermaid
flowchart LR
    EVSE["EVSE simulator<br/>192.168.100.10"] -->|"OCPP 1.6 / WebSocket"| CSMS["SteVe CSMS<br/>192.168.100.20"]
    ATT["Controlled A4 client<br/>192.168.100.30"] -->|"Impersonation test"| CSMS
    CSMS -->|"Network traffic"| IDS["Suricata"]
    CSMS -->|"PCAP flow features"| ML["Random Forest + Isolation Forest"]
    IDS -->|"Alerts"| WAZ["Wazuh SIEM<br/>192.168.100.30"]
    ML -->|"JSON alerts"| WAZ
```

*The `.30` VM hosts the Wazuh manager and is also used as a controlled test client. All addresses are from the isolated lab.*

## Selected experiment: A4 station impersonation

A controlled client claimed the identity of a legitimate charging station and sent forged OCPP status messages. The experiment captured the request, correlated network and application evidence, and generated security alerts.

**Observed evidence:**
- Suricata custom signature **SID `1000004`** identifies a station WebSocket path claimed from an unexpected lab address.
- The flow-based ML detector identified **5/5 A4 attack flows** in one subsequent evaluation.
- Earlier live tests confirmed ML alerts in Wazuh under custom rule **`100401`**.

These results apply to the controlled experiment and do **not** demonstrate reliable detection of all OCPP attacks.

## Machine-learning evaluation

The baseline evaluation processed **14 scored flows across 11 recordings** (including five controlled A4 captures). The combined ML detector had strong recall on this small test but substantial false positives.

| Flow-level metric | Combined detector | Known-attack verdicts only |
|:--|--:|--:|
| Accuracy | 57.1% | 85.7% |
| Precision | 45.5% | 71.4% |
| Recall | 100.0% | 100.0% |
| F1-score | 62.5% | 83.3% |
| False-positive rate | 66.7% | 22.2% |

**Preliminary held-out results, not final model performance.**

**Combined confusion matrix** (rows: actual normal / attack; columns: predicted normal / attack):

```text
[[3, 6],
 [0, 5]]
```

![Baseline confusion matrix](results/baseline_confusion_matrix.svg)

[Compare both confusion matrices](results/baseline_comparison.svg)

The original training dataset comprised **14 normal and 16 attack flows**, with decoded OCPP calls absent from every normal training example. Later diagnostics showed a full legitimate charging session could be misclassified as an attack. In addition, several normal validation captures represent slices of the same long-lived TCP connection rather than fully independent sessions. These are known evaluation limitations, not facts to conceal.

See [evaluation methodology and limitations](docs/EVALUATION.md) and [baseline metrics](results/baseline_independent_metrics.txt).

## Repository layout

| Directory | Contents |
|:--|:--|
| [`attacks/`](attacks/) | Controlled OCPP attack simulation |
| [`forensics/`](forensics/) | Forensic reconstruction and evidence ladder |
| [`ml/`](ml/) | Packet/flow features, training, inference, SIEM forwarding |
| [`monitoring/suricata/`](monitoring/suricata/) | Custom Suricata rules |
| [`monitoring/wazuh/`](monitoring/wazuh/) | Custom Wazuh rules |
| [`evaluation/`](evaluation/) | Dataset collection and evaluation scripts |
| [`results/`](results/) | Selected reproducible evaluation summaries |
| [`docs/`](docs/) | Setup guide, methodology and research report (when included) |
| [`screenshots/`](screenshots/) | Curated, redacted research evidence (when included) |

## Reproducing the research

**Requirements:** Linux VMs, an isolated network, SAP e-Mobility simulator, SteVe CSMS, Suricata, Wazuh, Python, `tcpdump`, and authorization to run experiments.

The repository contains *research scripts and custom configuration*, not VM images or redistributed copies of third-party platforms. Some scripts contain paths and addresses specific to the original lab and must be configured for other environments.

1. Read [`docs/SETUP.md`](docs/SETUP.md) for the lab layout, dependencies, and implementation caveats.
2. Install Python dependencies with `python3 -m pip install -r requirements.txt` inside a virtual environment. This list covers the core ML packages; confirm additional decoder dependencies from imports.
3. Use the scripts inside `ml/` and `evaluation/` only after reviewing their environment-specific paths.
4. Review [`docs/EVALUATION.md`](docs/EVALUATION.md) before interpreting any confusion matrix.

## Research takeaways

- End-to-end security monitoring can correlate controlled OCPP events with network and SIEM evidence.
- Detecting all attacks in a small sample is **not sufficient** when normal activity also triggers alerts.
- Training on idle legitimate traffic versus active attacker traffic introduces a serious **activity-label confounder**.
- Full-connection and partial-window capture semantics must be consistent across training and deployment.

## Technical report and experimental evidence

- [Research report with baseline ML evaluation (PDF)](docs/OCPP_Security_Research_Report_with_Baseline_ML_Evaluation.pdf)
- [Literature review (PDF)](docs/Literature_Review_OCPP_1_6J.pdf)
- [Detailed ML evaluation and limitations](docs/EVALUATION.md)
- [Report coverage and outstanding work](docs/REPORT_COVERAGE.md)

**Experimental screenshots:**

![ML alert output from the controlled A4 test](screenshots/ml_attack_detection.jpeg)

*Two attacker connections flagged by the ML detector during a controlled A4 experiment.*

![Matching Wazuh alerts](screenshots/wazuh_ml_alerts.jpeg)

*Wazuh manager confirms forwarded ML detections under rule 100401.*

## Documentation & ethics

- [Lab setup](docs/SETUP.md)
- [Evaluation and limitations](docs/EVALUATION.md)
- [Security and responsible use](SECURITY.md)

**Disclaimer:** All attack code is provided for authorized, isolated security testing. Never deploy these experiments against infrastructure without explicit permission.
