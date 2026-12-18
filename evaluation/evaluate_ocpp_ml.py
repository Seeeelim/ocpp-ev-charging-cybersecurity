#!/usr/bin/env python3
"""Independent evaluation of the installed OCPP flow predictor.

Run ONLY on newly collected, manually verified lab PCAPs that were never
used in model training, selection, threshold tuning, or demonstrations used
for model adjustments. Ground truth is based on the controlled lab actors:
  192.168.100.10 = legitimate station; 192.168.100.30 = A4 test client.
The model is not given those labels by this evaluation script.
"""
import argparse
import csv
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PREDICTION = re.compile(
    r'^\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d+)\s+'
    r'(?P<verdict>ATTACK \(known\)|ANOMALY \(unknown\)|normal)\s+'
    r'(?P<prob>\d+(?:\.\d+)?)\s*$'
)


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(1024 * 1024), b''):
            h.update(part)
    return h.hexdigest()


def score(truth, pred):
    c = Counter(zip(truth, pred))
    tn, fp, fn, tp = (c[('normal', 'normal')], c[('normal', 'attack')],
                      c[('attack', 'normal')], c[('attack', 'attack')])
    div = lambda x, y: x / y if y else None
    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    return dict(TN=tn, FP=fp, FN=fn, TP=tp, total=len(truth),
                accuracy=div(tp + tn, len(truth)),
                precision=precision,
                recall=recall,
                specificity=div(tn, tn + fp),
                false_positive_rate=div(fp, tn + fp),
                f1=div(2 * tp, 2 * tp + fp + fn),
                balanced_accuracy=((recall + div(tn, tn + fp))/2
                                   if recall is not None and (tn + fp) else None))


def wilson(k, n, z=1.96):
    if not n:
        return None
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    hw = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / den
    return [max(0, mid - hw), min(1, mid + hw)]


def fmt(v):
    return 'N/A' if v is None else f'{v * 100:.1f}%'


def svg_matrix(m, dest, headline):
    # Standard-library SVG, so matplotlib is not needed on the VM.
    nums = [[m['TN'], m['FP']], [m['FN'], m['TP']]]
    names = [['TN', 'FP'], ['FN', 'TP']]
    cells = []
    for i in range(2):
        for j in range(2):
            x, y = 185 + j * 190, 122 + i * 135
            val = nums[i][j]
            shade = '#eef2f5' if i == j else '#f6e9e9'
            cells.append(f'<rect x="{x}" y="{y}" width="180" height="125" rx="8" fill="{shade}" stroke="#87929c"/>')
            cells.append(f'<text x="{x + 90}" y="{y + 55}" text-anchor="middle" font-size="39" font-weight="bold">{val}</text>')
            cells.append(f'<text x="{x + 90}" y="{y + 87}" text-anchor="middle" font-size="16">{names[i][j]}</text>')
    body = '\n'.join(cells)
    dest.write_text(f'''<svg xmlns="http://www.w3.org/2000/svg" width="625" height="465" viewBox="0 0 625 465">
<rect width="625" height="465" fill="white"/>
<g fill="#15242d" font-family="Arial, sans-serif">
<text x="312" y="38" font-size="20" font-weight="bold" text-anchor="middle">{headline}</text>
<text x="390" y="75" font-size="17" text-anchor="middle">Predicted label</text>
<text x="275" y="108" font-size="15" text-anchor="middle">Normal</text>
<text x="465" y="108" font-size="15" text-anchor="middle">Attack</text>
<text x="32" y="205" font-size="17" transform="rotate(-90 32 205)" text-anchor="middle">Actual label</text>
<text x="170" y="190" text-anchor="end" font-size="16">Normal</text>
<text x="170" y="325" text-anchor="end" font-size="16">Attack</text>
{body}
<text x="312" y="420" font-size="13" text-anchor="middle">Counts from held-out laboratory recordings, not training scores</text>
</g></svg>''', encoding='utf-8')


def write_csv(dest, rows, fields):
    with dest.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    p = argparse.ArgumentParser(description='Evaluate OCPP ML on NEW, independent PCAP files')
    p.add_argument('--pcaps', type=Path, required=True, help='Fresh test captures (NORMAL-*.pcap and A4-*.pcap)')
    p.add_argument('--train-pcaps', type=Path, default=Path.home() / 'ml_pcaps')
    p.add_argument('--model', type=Path, default=Path.home() / 'ocpp_xir_ml/detector2.joblib')
    p.add_argument('--predictor', type=Path, default=Path.home() / 'ocpp_xir_ml/predict_flows.py')
    p.add_argument('--python', type=Path, default=Path.home() / 'ocpp_ml_venv/bin/python')
    p.add_argument('--out', type=Path, default=Path.home() / 'ml_evaluation_proof')
    p.add_argument('--normal-ip', default='192.168.100.10')
    p.add_argument('--attack-ip', default='192.168.100.30')
    args = p.parse_args()

    for path in (args.model, args.predictor, args.python):
        if not path.is_file():
            p.error(f'Missing required file: {path}')
    if not args.pcaps.is_dir():
        p.error(f'Missing test directory: {args.pcaps}')
    if not args.train_pcaps.is_dir():
        p.error(f'Missing training PCAP directory: {args.train_pcaps} (required for leakage check)')
    test_pcaps = sorted(args.pcaps.glob('*.pcap'))
    if not test_pcaps:
        p.error('No *.pcap files in test directory')
    train_pcaps = list(args.train_pcaps.glob('*.pcap'))
    if not train_pcaps:
        p.error('Training directory has no PCAPs; cannot verify exact-file overlap')
    train_hashes = {sha256(pc): pc.name for pc in train_pcaps}

    args.out.mkdir(parents=True, exist_ok=True)
    raw_dir = args.out / 'predictor_transcripts'
    raw_dir.mkdir(exist_ok=True)

    rows = []
    file_checks = []
    unrecognized = []
    seen_labels = set()
    for pc in test_pcaps:
        name = pc.name.upper()
        if name.startswith('NORMAL-'):
            scenario = 'normal'
        elif name.startswith('A4-'):
            scenario = 'a4'
        else:
            unrecognized.append(pc.name)
            continue
        digest = sha256(pc)
        if digest in train_hashes:
            raise SystemExit(f'LEAKAGE: {pc.name} is byte-identical to training PCAP {train_hashes[digest]}')
        if pc.name in {f.name for f in train_pcaps}:
            raise SystemExit(f'LEAKAGE WARNING: {pc.name} has a name already used in training; check provenance')

        run = subprocess.run([str(args.python), str(args.predictor), str(args.model), str(pc)],
                             capture_output=True, text=True)
        (raw_dir / f'{pc.stem}.txt').write_text(
            f'Command: {args.python} {args.predictor} {args.model} {pc}\nExit code: {run.returncode}\n\n'
            + run.stdout + '\nSTDERR:\n' + run.stderr, encoding='utf-8')
        if run.returncode not in (0, 1):
            raise SystemExit(f'Predictor error {run.returncode} on {pc.name}; see predictor_transcripts/')
        matches = [m.groupdict() for line in run.stdout.splitlines()
                   if (m := PREDICTION.match(line))]
        if not matches:
            raise SystemExit(f'No parseable predictions in {pc.name}; see predictor_transcripts/')
        n_attacker = 0
        n_normal = 0
        for m in matches:
            actor = m['ip']
            if actor == args.normal_ip:
                true = 'normal'; n_normal += 1
            elif actor == args.attack_ip and scenario == 'a4':
                true = 'attack'; n_attacker += 1
            elif actor == args.attack_ip and scenario == 'normal':
                raise SystemExit(f'CONTAMINATED NORMAL RUN: {pc.name} contains test client {actor}')
            else:
                continue  # Unknown participant: no ground-truth assignment
            verdict = m['verdict']
            predicted_combined = 'normal' if verdict == 'normal' else 'attack'
            predicted_rf = 'attack' if verdict == 'ATTACK (known)' else 'normal'
            rows.append(dict(run=pc.name, scenario=scenario, src_ip=actor, src_port=m['port'],
                             true_label=true, predicted_combined=predicted_combined,
                             predicted_rf_only=predicted_rf, verdict=verdict,
                             attack_probability=m['prob'], model_sha256=sha256(args.model)))
            seen_labels.add(true)
        if scenario == 'a4' and n_attacker == 0:
            raise SystemExit(f'INVALID A4 RUN: no attack-client flows found in {pc.name}')
        if scenario == 'normal' and n_normal == 0:
            raise SystemExit(f'INVALID NORMAL RUN: no legitimate station flows found in {pc.name}')
        file_checks.append(dict(pcap=pc.name, scenario=scenario, sha256=digest,
                                attacker_flows=n_attacker, normal_flows=n_normal,
                                predictor_exit=run.returncode))

    if seen_labels != {'normal', 'attack'}:
        raise SystemExit('Need both normal and attack flows in the independent dataset')
    if unrecognized:
        print('Skipped unrelated PCAP names:', ', '.join(unrecognized), file=sys.stderr)

    truth = [r['true_label'] for r in rows]
    combined = [r['predicted_combined'] for r in rows]
    rfonly = [r['predicted_rf_only'] for r in rows]
    combined_metrics = score(truth, combined)
    rf_metrics = score(truth, rfonly)
    attack_runs = sorted({r['run'] for r in rows if r['scenario'] == 'a4'})
    normal_runs = sorted({r['run'] for r in rows if r['scenario'] == 'normal'})
    byrun = defaultdict(list)
    for r in rows:
        byrun[r['run']].append(r)
    # Run-level: positive if any attacker flow flagged for an A4 recording;
    # normal run is false positive if any normal flow flagged.
    run_true, run_pred = [], []
    for run in normal_runs:
        run_true.append('normal')
        run_pred.append('attack' if any(x['predicted_combined'] == 'attack' for x in byrun[run]) else 'normal')
    for run in attack_runs:
        run_true.append('attack')
        run_pred.append('attack' if any(x['true_label'] == 'attack' and x['predicted_combined'] == 'attack'
                                        for x in byrun[run]) else 'normal')
    run_metrics = score(run_true, run_pred)
    combined_metrics['recall_wilson_95'] = wilson(combined_metrics['TP'], combined_metrics['TP'] + combined_metrics['FN'])
    combined_metrics['specificity_wilson_95'] = wilson(combined_metrics['TN'], combined_metrics['TN'] + combined_metrics['FP'])

    write_csv(args.out / 'flow_predictions.csv', rows, list(rows[0].keys()))
    write_csv(args.out / 'pcap_provenance.csv', file_checks, list(file_checks[0].keys()))
    svg_matrix(combined_metrics, args.out / 'confusion_matrix.svg', 'OCPP ML: Combined detection')
    svg_matrix(rf_metrics, args.out / 'confusion_matrix_rf_only.svg', 'OCPP ML: Known-attack verdict only')
    report = {
        'evaluated_utc': datetime.now(timezone.utc).isoformat(),
        'model': str(args.model), 'model_sha256': sha256(args.model),
        'predictor_sha256': sha256(args.predictor),
        'training_directory': str(args.train_pcaps), 'test_directory': str(args.pcaps),
        'training_pcap_count': len(train_pcaps), 'test_pcap_count': len(file_checks),
        'distinct_normal_runs': len(normal_runs), 'distinct_a4_runs': len(attack_runs),
        'ground_truth': 'controlled source roles (.10 legitimate, .30 A4 client), not inferred by model',
        'combined_flow_level': combined_metrics,
        'known_attack_verdict_flow_level': rf_metrics,
        'combined_run_level': run_metrics,
        'important_notes': [
            'The two classifiers cannot be evaluated separately from combined verdict alone: '
            'RF-only shown here means known-attack verdict, not necessarily internal RF scores.',
            'A4 test attempts must be checked against their attack transcripts and SteVe logs.',
            'Exact PCAP checksum overlap with training checked. Different windows of one long-lived '
            'TCP connection can still cause correlated examples.',
            'These scores are independent only if ALL test runs were excluded from training and tuning.'
        ]
    }
    (args.out / 'metrics.json').write_text(json.dumps(report, indent=2), encoding='utf-8')

    def show(label, stats):
        return (f'{label}\n'
                f'  Confusion matrix (rows actual Normal, Attack; columns predicted Normal, Attack):\n'
                f'  [[{stats["TN"]}, {stats["FP"]}], [{stats["FN"]}, {stats["TP"]}]]\n'
                f'  Accuracy={fmt(stats["accuracy"])}  Precision={fmt(stats["precision"])}  '
                f'Recall={fmt(stats["recall"])}  F1={fmt(stats["f1"])}\n'
                f'  Specificity={fmt(stats["specificity"])}  FPR={fmt(stats["false_positive_rate"])}\n')

    readable = (f'INDEPENDENT ML EVALUATION\n'
                f'Test PCAPs={len(file_checks)} | A4 runs={len(attack_runs)} | NORMAL runs={len(normal_runs)}\n'
                f'Flows scored={len(rows)} | Model SHA256={sha256(args.model)}\n\n'
                + show('COMBINED, FLOW-LEVEL', combined_metrics) + '\n'
                + show('KNOWN-ATTACK VERDICTS ONLY, FLOW-LEVEL', rf_metrics) + '\n'
                + show('COMBINED, RUN-LEVEL', run_metrics) + '\n'
                + 'CAVEAT: A4 labels use controlled client IP for evaluation only. '
                  'Validate attack logs. Do not mix training captures or overlapping portions '
                  'of the same TCP connection into evaluation.\n')
    (args.out / 'metrics.txt').write_text(readable, encoding='utf-8')
    (args.out / 'sha256_manifest.txt').write_text(
        ''.join(f'{item["sha256"]}  {args.pcaps / item["pcap"]}\n' for item in file_checks), encoding='utf-8')
    print(readable)
    print('EVIDENCE:', args.out)


if __name__ == '__main__':
    main()
