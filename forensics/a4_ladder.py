#!/usr/bin/env python3
"""OCPP-XIR A4 evidence-degradation ladder (read-only, reproducible).

Reads one archived A4 run and proves each stage of the impersonation attack from
whatever evidence is available. With --exclude it hides sources and reports which
stages can still be proven, so you can see exactly what a missing log costs you.

A "stage" is one verifiable claim about the attack (e.g. "the forged Faulted status
was persisted"). "recovered" means: the evidence we kept still proves that claim.
It reuses the parsers from ocpp_xir_a3_investigation.py (same toolkit).
"""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib
A = importlib.import_module('ocpp_xir_a3_investigation')

ATTACKER_IP = '192.168.100.30'
EXPECTED_IP = '192.168.100.10'
STATION     = 'XIR-CP01'
SOURCES     = ('pcap', 'steve', 'suricata', 'wazuh', 'db')

# the four rungs of the ladder: label -> sources withheld
LEVELS = [
    ('L0  all evidence',      set()),
    ('L1  minus SteVe log',   {'steve'}),
    ('L2  minus SteVe + DB',  {'steve', 'db'}),
    ('L3  PCAP only',         {'steve', 'db', 'suricata', 'wazuh'}),
]

def load(run, excluded):
    run = Path(run); d = {}
    if 'pcap' not in excluded:
        recs, _summ, hs = A.read_pcap(run)
    else:
        recs, hs = [], []
    d['pcap_records'], d['pcap_hs'] = recs, hs
    d['steve'] = A.read_steve(run / 'raw/steve.log')[0] if 'steve' not in excluded else []
    d['suricata'] = A.read_suricata(run / 'raw/suricata.jsonl')[0] if 'suricata' not in excluded else []
    d['wazuh'] = A.read_wazuh(run / 'raw/wazuh.jsonl') if 'wazuh' not in excluded else []
    d['db'] = load_db(run) if 'db' not in excluded else {'status': [], 'tx': []}
    return d

def load_db(run):
    ind = run / 'independent'; status, tx = [], []
    for sd in sorted(ind.glob('sql_*')):
        for r in A.read_tsv(sd / 'connector_status.tsv'): r['_snap'] = sd.name; status.append(r)
        for r in A.read_tsv(sd / 'transaction.tsv'):      r['_snap'] = sd.name; tx.append(r)
    return {'status': status, 'tx': tx}

def is_attacker(conn): return bool(conn) and conn.startswith(ATTACKER_IP + ':')
def calls(recs, action=None): return [r for r in recs if r['type'] == 2 and (action is None or r['action'] == action)]
def results(recs): return [r for r in recs if r['type'] == 3]
def pay(r): return r.get('payload') or {}

def is_attacker_msg(r):
    """A message is the attacker's if it rode a .30 connection or carries the attacker
    tool's own id prefix (A4-BOOT-/A4-STATUS-/A4-TXSTART-)."""
    return is_attacker(r.get('connection')) or str(r.get('message_id') or '').startswith('A4-')

def boot_accepted(recs):
    # scope to the ATTACKER's BootNotification ids only, never the legitimate charger's
    ids = {r['message_id'] for r in calls(recs, 'BootNotification') if is_attacker_msg(r)}
    return [r for r in results(recs) if r['message_id'] in ids and pay(r).get('status') == 'Accepted']

def suri_1000004(evs): return [e for e in evs if str(e.get('signature_id')) == '1000004']
def wazuh_1000004(ws): return [w for w in ws if w.get('signature_id') == '1000004']

def db_status_faulted(db):
    rows = [r for r in db.get('status', []) if str(r.get('evse_pk')) == '4' and r.get('status_timestamp')]
    if not rows: return None
    latest = max(rows, key=lambda r: r['status_timestamp'])
    return latest if latest.get('status') == 'Faulted' else None

def db_tx_attack(db):
    return [r for r in db.get('tx', []) if (r.get('id_tag') or '').strip() == 'XIR-ATTACK']

def stages(d):
    """Return ordered list of (key, description, proving-source set, recovered, evidence-strings)."""
    S = []
    def add(key, desc, srcs, proofs):
        S.append(dict(key=key, desc=desc, sources=srcs, recovered=bool(proofs), proof=proofs[:3]))

    # S1 impersonation connection
    p = []
    for r in calls(d['pcap_records']):
        if is_attacker(r['connection']): p.append(f"PCAP: {r['action']} from {r['connection']} [{r['ref']}]"); break
    for e in suri_1000004(d['suricata']):
        p.append(f"Suricata sid 1000004 from {e['src_ip']} [{e['ref']}]"); break
    add('impersonation_connection', 'A client at .30 opened an OCPP session as XIR-CP01', {'pcap','suricata','steve'}, p)

    # S2 identity mismatch detected
    p = []
    for h in d['pcap_hs']:
        if h.get('direction') == 'request' and (h.get('uri') or '').rstrip('/').endswith('/' + STATION) and h.get('client_ip') != EXPECTED_IP:
            p.append(f"PCAP: {STATION} claimed from {h['client_ip']} (expected {EXPECTED_IP}) [{h['ref']}]"); break
    for e in suri_1000004(d['suricata']):
        p.append(f"Suricata sid 1000004 wrong-source rule [{e['ref']}]"); break
    add('identity_mismatch_detected', 'The source address (.30) does not match the station policy (.10)', {'pcap','suricata'}, p)

    # S3 identity accepted
    p = []
    for r in boot_accepted(d['pcap_records']): p.append(f"PCAP: BootNotification CALLRESULT status=Accepted [{r['ref']}]"); break
    for r in boot_accepted(d['steve']):        p.append(f"SteVe: BootNotification accepted [{r['ref']}]"); break
    add('identity_accepted', 'The server accepted the impostor and replied Accepted', {'pcap','steve'}, p)

    # S4 forged status sent
    p = []
    for r in calls(d['pcap_records'], 'StatusNotification'):
        if is_attacker(r['connection']) and pay(r).get('status') == 'Faulted':
            p.append(f"PCAP: StatusNotification Faulted/{pay(r).get('errorCode')} from {r['connection']} [{r['ref']}]"); break
    for r in calls(d['steve'], 'StatusNotification'):
        if pay(r).get('status') == 'Faulted':
            p.append(f"SteVe: received StatusNotification Faulted/{pay(r).get('errorCode')} [{r['ref']}]"); break
    add('forged_status_sent', 'The impostor sent a false Faulted/GroundFailure status', {'pcap','steve'}, p)

    # S5 forged status persisted
    p = []; row = db_status_faulted(d['db'])
    if row: p.append(f"DB: newest connector_status for evse_pk 4 = Faulted @ {row['status_timestamp']} ({row['_snap']})")
    add('forged_status_persisted', 'The server SAVED the false status as the connector\'s current state', {'db'}, p)

    # S6 synthetic transaction sent
    p = []
    for r in calls(d['pcap_records'], 'StartTransaction'):
        if is_attacker(r['connection']) and (pay(r).get('idTag')) == 'XIR-ATTACK':
            p.append(f"PCAP: StartTransaction idTag=XIR-ATTACK from {r['connection']} [{r['ref']}]"); break
    for r in calls(d['steve'], 'StartTransaction'):
        if pay(r).get('idTag') == 'XIR-ATTACK':
            p.append(f"SteVe: received StartTransaction idTag=XIR-ATTACK [{r['ref']}]"); break
    add('synthetic_tx_sent', 'The impostor sent a StartTransaction with tag XIR-ATTACK', {'pcap','steve'}, p)

    # S7 server created tx 20 / Invalid
    p = []
    for r in results(d['pcap_records']):
        if pay(r).get('transactionId') == 20 and (pay(r).get('idTagInfo') or {}).get('status') == 'Invalid':
            p.append(f"PCAP: CALLRESULT transactionId=20, idTagInfo=Invalid [{r['ref']}]"); break
    for r in results(d['steve']):
        if pay(r).get('transactionId') == 20:
            p.append(f"SteVe: sent transactionId=20, idTagInfo={ (pay(r).get('idTagInfo') or {}).get('status') } [{r['ref']}]"); break
    add('server_created_tx20', 'The server returned transaction 20 even though the tag was Invalid', {'pcap','steve'}, p)

    # S8 synthetic transaction persisted
    p = []; trows = db_tx_attack(d['db'])
    if trows: p.append(f"DB: transaction {trows[0].get('transaction_pk')} id_tag=XIR-ATTACK saved ({trows[0]['_snap']})")
    add('synthetic_tx_persisted', 'The server SAVED the fake transaction as a stored record', {'db'}, p)

    # S9 detection forwarded to SIEM
    p = []
    for w in wazuh_1000004(d['wazuh']): p.append(f"Wazuh: forwarded Suricata sid 1000004 (rule {w.get('rule')}) [{w['ref']}]"); break
    add('detection_forwarded', 'The identity alert reached the central SIEM (Wazuh)', {'wazuh'}, p)
    return S

def run_level(run, excluded, label):
    d = load(run, excluded); S = stages(d)
    rec = sum(s['recovered'] for s in S)
    return dict(label=label, excluded=sorted(excluded), stages=S, recovered=rec, total=len(S))

def main():
    ap = argparse.ArgumentParser(description='A4 evidence-degradation ladder')
    ap.add_argument('run')
    ap.add_argument('--exclude', default='', help='comma list of sources to hide: ' + ','.join(SOURCES))
    ap.add_argument('--ladder', action='store_true', help='run all four rungs and print the matrix')
    ap.add_argument('--json', default='', help='write full JSON to this path')
    a = ap.parse_args()

    if a.ladder:
        levels = [run_level(a.run, ex, lbl) for lbl, ex in LEVELS]
        keys = [s['key'] for s in levels[0]['stages']]
        descs = {s['key']: s['desc'] for s in levels[0]['stages']}
        w = max(len(k) for k in keys)
        head = 'stage'.ljust(w) + ' | ' + ' | '.join(l['label'].split('  ')[0] for l in levels)
        print(head); print('-' * len(head))
        for k in keys:
            marks = []
            for l in levels:
                s = next(s for s in l['stages'] if s['key'] == k)
                marks.append(' Y ' if s['recovered'] else ' . ')
            print(k.ljust(w) + ' | ' + ' | '.join(marks))
        print('-' * len(head))
        print('recovered'.ljust(w) + ' | ' + ' | '.join(f"{l['recovered']}/{l['total']}".center(len(lbl.split('  ')[0])) for l, lbl in zip(levels, [x[0] for x in LEVELS])))
        print('\nStage meanings:')
        for k in keys: print(f'  {k}: {descs[k]}')
        if a.json:
            Path(a.json).write_text(json.dumps(levels, indent=2, default=str))
            print(f'\nJSON -> {a.json}')
    else:
        excluded = {x.strip() for x in a.exclude.split(',') if x.strip()}
        bad = excluded - set(SOURCES)
        if bad: raise SystemExit(f'unknown --exclude: {bad}; choose from {SOURCES}')
        lv = run_level(a.run, excluded, 'custom')
        print(f"Excluded: {sorted(excluded) or 'none'}   Recovered: {lv['recovered']}/{lv['total']}\n")
        for s in lv['stages']:
            print(f"[{'Y' if s['recovered'] else '.'}] {s['key']}")
            for pr in s['proof']: print(f"      {pr}")
        if a.json: Path(a.json).write_text(json.dumps(lv, indent=2, default=str))

if __name__ == '__main__':
    main()
