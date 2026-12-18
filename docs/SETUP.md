# Laboratory setup and reproduction notes

## Environment

| VM | Lab address | Purpose |
|---|---|---|
| EVSE simulator | `192.168.100.10` | SAP e-Mobility station, identity `XIR-CP01` |
| OCPP CSMS | `192.168.100.20` | SteVe server on TCP `8180`, tcpdump, Suricata, Python ML detector |
| Wazuh SIEM / controlled test client | `192.168.100.30` | Wazuh manager, controlled A4 client |

The lab operates on an isolated host-only `192.168.100.0/24` network. These are example lab settings, not recommended production network settings. The original lab used OCPP 1.6 over a non-TLS WebSocket profile for controlled research; do not extrapolate this setup to production security recommendations.

## Prerequisites

- Linux, Python 3 and a dedicated virtual environment.
- Installed, separately obtained **SteVe**, **SAP e-Mobility charging station simulator**, **Suricata**, **Wazuh** and `tcpdump`.
- Permission to run controlled research scenarios.

The third-party applications and complete VM images are **not** bundled in this repository.

## Source-code layout

- `ml/flow_features.py`: derives per-flow features from packet captures; imports `ml/ocpp_xir_a3_investigation.py`.
- `ml/train_final.py`: trains Random Forest and Isolation Forest models.
- `ml/predict_flows.py`: scores a PCAP; exit status `1` indicates a flagged flow and is not a Python exception.
- `ml/ml_watch.sh`, `ml/ml_to_wazuh.py`: capture-driven alerting and forwarding.
- `attacks/a4_impact.py`: controlled impersonation-test client.
- `forensics/a4_ladder.py`: evidence reconstruction under different evidence availability assumptions.
- `evaluation/`: collection and metric-generation scripts. Review the scripts' absolute paths before use.

## Python environment

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
```

The requirements file lists core model dependencies and may need to be expanded for the packet-analysis modules in your environment. To find direct imports:

```bash
grep -hE '^(import|from) ' ml/*.py attacks/*.py forensics/*.py evaluation/*.py
```

## Training and inference

The *original lab* trained a model bundle from a feature CSV, e.g.:

```bash
python3 ml/train_final.py /path/to/training_flows.csv /path/to/model.joblib
python3 ml/predict_flows.py /path/to/model.joblib /path/to/capture.pcap
```

Training input data are deliberately **not** included as raw PCAPs in the public repository until reviewed and approved for release. Saved `.joblib` models are also excluded by default.

### Live integration in the original lab

The monitoring watcher ran on the CSMS VM with interface `enp0s8`. The original environment included an agent input for `/var/log/ocpp_ml_alerts.json`, forwarding JSON alerts to Wazuh. Custom Wazuh ML detection used rule `100401`.

**Important:** Some scripts embed `/home/selim/...` and the original lab's IP addresses. Edit paths for your own environment before running; do not assume that cloning the repository reproduces all VM services automatically.

## Validation hygiene

Keep training, tuning, and final evaluation recordings separate. The prior evaluation dataset was used to investigate false positives; it is not an untouched final test set for a retrained model. Avoid splitting overlapping portions of the same TCP connection between train and test.
