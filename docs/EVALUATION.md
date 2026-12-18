> **Published baseline:** 14 flow observations from 11 PCAP recordings (5 A4 attack flows and 9 normal flow observations). These do not represent 14 fully independent charging sessions. Baseline metrics are exact arithmetic for these observations, not production reliability guarantees.

# Machine-learning evaluation and limitations

## Evaluation scope

The baseline evaluation used 11 PCAP files and scored 14 OCPP client flows: five controlled A4 attack flows and nine normal flows. Several normal PCAPs captured partial windows of the *same long-lived legitimate TCP connection*, so the flow count must not be interpreted as 14 independent real-world sessions.

## Baseline confusion matrices

Rows are true labels `[normal, attack]`, columns are predicted `[normal, attack]`.

### Combined detector (Random Forest OR Isolation Forest)

```text
[[TN=3, FP=6],
 [FN=0, TP=5]]
```

- Accuracy: **57.1%**
- Precision: **45.5%**
- Recall: **100.0%**
- F1-score: **62.5%**
- False-positive rate: **66.7%**

### Known-attack verdicts only

```text
[[TN=7, FP=2],
 [FN=0, TP=5]]
```

- Accuracy: **85.7%**
- Precision: **71.4%**
- Recall: **100.0%**
- F1-score: **83.3%**
- False-positive rate: **22.2%**

### Run-level combined detector

All six normal PCAP recordings produced a combined alert, as did all five A4 recordings. Run-level specificity on this collection was **0%**. A PCAP can contain more than one flow; run-level and flow-level results must not be conflated.

## Method and reproducibility

See `evaluation/evaluate_ocpp_ml.py` for the evaluation script and `results/baseline_independent_metrics.txt` for the archived output. The original evaluation records included per-flow verdicts, model fingerprint and PCAP hashes, but raw PCAPs are deliberately excluded from the public repository pending review.

## Critical limitations

1. **Small sample:** 30 training flows (14 normal, 16 attack) and five tested A4 attack flows in this evaluation.
2. **Training confounder:** all 14 normal training flows had zero decoded OCPP calls; all 16 attack training flows contained one `StatusNotification` call. The model could exploit this incidental collection difference.
3. **False positives:** a later full legitimate session with decoded OCPP activity was classified as `ATTACK (known)` with attack probability 0.97.
4. **Windowing:** continuous monitoring can capture partial WebSocket connections. Model behavior across complete connections and arbitrary capture windows was inconsistent.
5. **Generalization:** successful A4 detection does not establish accurate detection of unfamiliar attacks; Isolation Forest produced substantial false alarms on legitimate traffic.
6. **Revalidation needed:** a corrected model must be tested on fresh, untouched recordings grouped by actual connections and sessions, with explicit evidence of normal charge completion and attack execution.

## Planned next evaluation

Collect varied, complete normal charging sessions and representative partial-window traffic; prepare training and development splits by session; correct or audit flow-feature extraction; then test a frozen model on genuinely new normal and controlled-attack sessions. Report both flow-level and run-level metrics with uncertainty appropriate to sample size. Do not silently replace the baseline metrics.
