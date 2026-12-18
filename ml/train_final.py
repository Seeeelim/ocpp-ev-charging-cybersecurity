#!/usr/bin/env python3
"""Train BOTH layers of the OCPP-XIR detector and save them in one bundle:
  - supervised Random Forest (normal vs attack) -> accurate on KNOWN attacks
  - unsupervised Isolation Forest (trained on normal only) -> flags UNKNOWN attacks
The IP/port are never used as features (kept only as label/group)."""
import sys, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, LeaveOneGroupOut, cross_val_predict
from sklearn.metrics import classification_report, confusion_matrix
import joblib

LEAK=['run','client_ip','client_port','label']
ANOM_FEATS=['log_pps','log_iatm','iat_std','ocpp_rate','concurrent_sessions']

def anom_frame(df):
    e=pd.DataFrame(index=df.index)
    e['log_pps']=np.log1p(df.pkts_per_sec); e['log_iatm']=np.log1p(df.iat_mean)
    e['iat_std']=df.iat_std; e['ocpp_rate']=df.ocpp_calls/(df.duration+0.5)
    e['concurrent_sessions']=df.concurrent_sessions
    return e[ANOM_FEATS]

def main():
    df=pd.read_csv(sys.argv[1]); df=df[df.label.isin(['normal','attack'])].reset_index(drop=True)
    print(f"flows: {len(df)}  attack={sum(df.label=='attack')} normal={sum(df.label=='normal')}")
    sup_feats=[c for c in df.columns if c not in LEAK]
    X=df[sup_feats].fillna(0); y=df.label.values; groups=df.run.values

    # ---- Layer 1: supervised ----
    clf=RandomForestClassifier(n_estimators=400, class_weight='balanced', random_state=0)
    yp=cross_val_predict(clf, X, y, cv=StratifiedKFold(5,shuffle=True,random_state=0))
    print("\n[Layer 1] Supervised RF  (5-fold, no IP)")
    print(confusion_matrix(y,yp,labels=['attack','normal']))
    print(classification_report(y,yp,labels=['attack','normal'],digits=3,zero_division=0))
    ypg=cross_val_predict(clf, X, y, cv=LeaveOneGroupOut(), groups=groups)
    print("[Layer 1] Supervised RF  (leave-one-run-out) attack recall = %.0f%%" %
          (100*((ypg=='attack')&(y=='attack')).sum()/ (y=='attack').sum()))
    clf.fit(X,y)

    # ---- Layer 2: anomaly (train on normal only) ----
    A=anom_frame(df); An=A[y=='normal']
    sc=StandardScaler().fit(An)
    iso=IsolationForest(n_estimators=500, contamination=0.15, random_state=0).fit(sc.transform(An))
    pred=iso.predict(sc.transform(A))
    rec=((pred==-1)&(y=='attack')).sum()/(y=='attack').sum()
    fp =((pred==-1)&(y=='normal')).sum()/(y=='normal').sum()
    print(f"\n[Layer 2] Anomaly IForest (trained on NORMAL only): attack recall={rec:.0%}  false-pos={fp:.0%}")

    joblib.dump({'supervised':clf,'sup_features':sup_feats,
                 'anomaly':iso,'anom_scaler':sc,'anom_features':ANOM_FEATS},
                sys.argv[2])
    print(f"\nsaved two-layer bundle -> {sys.argv[2]}")

if __name__=='__main__': main()
