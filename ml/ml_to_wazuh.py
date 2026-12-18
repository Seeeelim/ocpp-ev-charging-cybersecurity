#!/usr/bin/env python3
"""Score a pcap and append one JSON alert per flagged flow to a log Wazuh tails.
Usage: ml_to_wazuh.py detector2.joblib capture.pcap /var/log/ocpp_ml_alerts.json"""
import sys, json, joblib, numpy as np, pandas as pd, datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flow_features as FF, predict_flows as PF
def main():
    B=joblib.load(sys.argv[1]); pcap=Path(sys.argv[2]); logf=sys.argv[3]
    rows=FF.features_for_pcap(pcap, pcap.name)
    if not rows: return
    df=pd.DataFrame(rows)
    X=df.reindex(columns=B['sup_features'], fill_value=0).fillna(0)
    sup=B['supervised'].predict(X)
    prob=B['supervised'].predict_proba(X)[:, list(B['supervised'].classes_).index('attack')]
    A=B['anom_scaler'].transform(PF.anom_frame(df, B['anom_features']).fillna(0))
    anom=(B['anomaly'].predict(A)==-1)
    with open(logf,'a') as f:
        for i,r in df.iterrows():
            known=sup[i]=='attack'
            if not (known or anom[i]): continue
            f.write(json.dumps({
                "integration":"ocpp_xir_ml",
                "timestamp":datetime.datetime.utcnow().isoformat()+"Z",
                "src_ip":r.client_ip, "src_port":int(r.client_port),
                "verdict":"known_attack" if known else "anomaly",
                "attack_prob":round(float(prob[i]),2), "pcap":pcap.name})+"\n")
if __name__=='__main__': main()
