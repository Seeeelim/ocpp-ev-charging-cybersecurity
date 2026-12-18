#!/usr/bin/env python3
"""Score a pcap with the two-layer OCPP-XIR detector.
Usage: predict_flows.py detector2.joblib capture.pcap
Layer 1 (supervised) names known attacks; Layer 2 (anomaly) flags unknown ones.
Exits 1 if any flow is flagged by either layer."""
import sys, joblib, numpy as np, pandas as pd
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flow_features as FF

def anom_frame(df, feats):
    e=pd.DataFrame(index=df.index)
    e['log_pps']=np.log1p(df.pkts_per_sec); e['log_iatm']=np.log1p(df.iat_mean)
    e['iat_std']=df.iat_std; e['ocpp_rate']=df.ocpp_calls/(df.duration+0.5)
    e['concurrent_sessions']=df.concurrent_sessions
    return e[feats]

def main():
    B=joblib.load(sys.argv[1]); pcap=Path(sys.argv[2])
    rows=FF.features_for_pcap(pcap, pcap.name)
    if not rows: print("no OCPP flows found"); sys.exit(0)
    df=pd.DataFrame(rows)
    # Layer 1 supervised
    X=df.reindex(columns=B['sup_features'], fill_value=0).fillna(0)
    sup=B['supervised'].predict(X)
    prob=B['supervised'].predict_proba(X)[:, list(B['supervised'].classes_).index('attack')]
    # Layer 2 anomaly
    A=B['anom_scaler'].transform(anom_frame(df, B['anom_features']).fillna(0))
    anom=(B['anomaly'].predict(A)==-1)
    df['supervised']=sup; df['attack_prob']=prob; df['anomaly']=anom
    def verdict(r):
        if r.supervised=='attack': return 'ATTACK (known)'
        if r.anomaly:              return 'ANOMALY (unknown)'
        return 'normal'
    df['verdict']=df.apply(verdict,axis=1)
    print(f"{'flow (client)':26} {'verdict':18} atk_prob")
    for _,r in df.sort_values('attack_prob',ascending=False).iterrows():
        print(f"{r.client_ip+':'+str(int(r.client_port)):26} {r.verdict:18} {r.attack_prob:.2f}")
    flagged=int(((df.supervised=='attack')|(df.anomaly)).sum())
    print(f"\n{flagged} of {len(df)} flows flagged  "
          f"({int((df.supervised=='attack').sum())} known-attack, "
          f"{int(((df.supervised!='attack')&df.anomaly).sum())} anomaly-only)")
    sys.exit(1 if flagged else 0)

if __name__=='__main__': main()
