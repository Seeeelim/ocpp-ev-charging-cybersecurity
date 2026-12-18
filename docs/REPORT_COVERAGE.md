# Documentation coverage and known gaps

## What the research report establishes

The report documents the three-VM architecture, routine OCPP charging, SteVe/MariaDB evidence, Suricata and Wazuh monitoring, packet capture, a controlled A4 station-impersonation case, forged connector status and synthetic transaction evidence, reconstruction under missing logs, and the ML-to-Wazuh integration. The new appendix on pages 16–17 adds the November 22 baseline classifier evaluation and its limitations.

## Measured reconstruction completeness

| Evidence condition | Reconstructed stages |
| --- | ---: |
| All evidence | 9/9 |
| Without SteVe application logs | 9/9 |
| Without SteVe logs or database | 7/9 |
| PCAP alone | 6/9 |

These are reconstruction-completeness counts for the documented A4 case. They are **not** attack-detection accuracy, recall, or model classification metrics.

## Remaining work before claiming a fully reproducible research release

1. Independent deployment from the repository is **not yet demonstrated**. SteVe, SAP simulation, Wazuh and Suricata have external installation dependencies, and some scripts contain lab-specific absolute paths.
2. The baseline ML training set underrepresents legitimate active OCPP traffic. A fresh, untouched evaluation of a corrected detector has **not** yet been reported.
3. The recorded 11-PCAP evaluation is small and the normal windows are correlated. Do not interpret sample recall 100% as a general performance estimate.
4. Detailed validation of other attack variants, model calibration, false positives under realistic workloads, and production security measures is outside the demonstrated results.
5. Do not distribute raw PCAPs, database dumps, private credentials or full infrastructure configurations without explicit review. Some may contain data not appropriate for a public GitHub repository.
6. The literature review was written during an earlier project-planning stage and includes forward-looking statements. The research report and evaluation appendix describe the observed implementations and results.

## Recommended next improvements

- Add a portable bootstrap/configuration file for the OCPP, ML and SIEM pipeline.
- Add tests with synthetic input and end-to-end validation scenarios.
- Separate code, lab configurations, third-party software and raw captured evidence clearly.
- Collect truly independent normal and attack sessions after model improvements, then compare with the preserved baseline.
