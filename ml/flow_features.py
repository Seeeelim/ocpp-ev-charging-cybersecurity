#!/usr/bin/env python3
"""Per-flow feature extraction for OCPP impersonation detection.
One row = one TCP connection (OCPP WebSocket) to the CSMS.
Behavioural features only; the source IP/port are kept as LABEL/GROUP, never as model features.
Reuses the tested packet + OCPP decoders from ocpp_xir_a3_investigation.py."""
import sys, csv, tempfile, shutil, statistics as st
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib
A = importlib.import_module('ocpp_xir_a3_investigation')
CSMS=A.CSMS_IP; PORTS=A.LAB_PORTS
OCPP_ACTIONS=['BootNotification','Heartbeat','StatusNotification','StartTransaction','StopTransaction','MeterValues','Authorize']

def client_of(src,sp,dst,dp):
    if dst==CSMS and dp in PORTS: return (src,sp)
    if src==CSMS and sp in PORTS: return (dst,dp)
    return None

def ocpp_by_flow(pcap):
    """Decode OCPP frames and group per client flow using the analyzer's decoder."""
    tmp=Path(tempfile.mkdtemp()); (tmp/'independent').mkdir()
    shutil.copy(pcap, tmp/'independent'/'ocpp.pcap')
    out={}
    try:
        recs,_,_=A.read_pcap(tmp)
        for r in recs:
            conn=r.get('connection') or ''
            # connection = "a:ap>b:bp"; client = the side that isn't CSMS:PORT
            try:
                left,right=conn.split('>'); 
                la,lp=left.rsplit(':',1); ra,rp=right.rsplit(':',1)
            except ValueError: continue
            client=(la,int(lp)) if not(la==CSMS and int(lp) in PORTS) else (ra,int(rp))
            d=out.setdefault(client, {'calls':0,'results':0,'actions':{}})
            if r['type']==2:
                d['calls']+=1; a=r.get('action'); d['actions'][a]=d['actions'].get(a,0)+1
            elif r['type']==3: d['results']+=1
    finally: shutil.rmtree(tmp, ignore_errors=True)
    return out

def features_for_pcap(pcap, runlabel):
    flows={}  # client -> list of (time, dir, paylen)
    for t,raw in A.iter_pcap_packets(pcap):
        seg=A.tcp_segment(raw)
        if not seg: continue
        src,sp,dst,dp,seqn,data=seg
        c=client_of(src,sp,dst,dp)
        if not c: continue
        direction='c2s' if dst==CSMS else 's2c'
        flows.setdefault(c,[]).append((t,direction,len(data)))
    ocpp=ocpp_by_flow(pcap)
    # per-flow time intervals, to measure concurrent sessions for the same station.
    # (single-station lab: every OCPP flow targets XIR-CP01, so overlapping flows == duplicate sessions.)
    intervals={}
    for c,pk in flows.items():
        ts=[p[0].timestamp() for p in pk]; intervals[c]=(min(ts),max(ts))
    def concurrent(c):
        a0,a1=intervals[c]; n=0
        for o,(b0,b1) in intervals.items():
            if o==c: continue
            if a0<=b1 and b0<=a1: n+=1   # time overlap
        return n
    rows=[]
    for (ip,port),pkts in flows.items():
        pkts.sort(key=lambda x:x[0])
        times=[p[0].timestamp() for p in pkts]
        c2s=[p for p in pkts if p[1]=='c2s']; s2c=[p for p in pkts if p[1]=='s2c']
        dur=(times[-1]-times[0]) if len(times)>1 else 0.0
        iats=[t2-t1 for t1,t2 in zip(times,times[1:])]
        o=ocpp.get((ip,port),{'calls':0,'results':0,'actions':{}})
        acts=o['actions']
        row={
            'run':runlabel, 'client_ip':ip, 'client_port':port,
            'n_pkts':len(pkts), 'n_pkts_c2s':len(c2s), 'n_pkts_s2c':len(s2c),
            'ratio_c2s':(len(c2s)/len(pkts)) if pkts else 0,
            'bytes_c2s':sum(p[2] for p in c2s), 'bytes_s2c':sum(p[2] for p in s2c),
            'mean_len_c2s':(st.mean([p[2] for p in c2s]) if c2s else 0),
            'mean_len_s2c':(st.mean([p[2] for p in s2c]) if s2c else 0),
            'duration':dur,
            'pkts_per_sec':(len(pkts)/dur) if dur>0 else 0,
            'iat_mean':(st.mean(iats) if iats else 0),
            'iat_std':(st.pstdev(iats) if len(iats)>1 else 0),
            'ocpp_calls':o['calls'], 'ocpp_results':o['results'],
            'n_distinct_actions':len(acts),
            'concurrent_sessions':concurrent((ip,port)),
        }
        for a in OCPP_ACTIONS: row[f'act_{a}']=acts.get(a,0)
        row['has_heartbeat']=1 if acts.get('Heartbeat',0)>0 else 0
        # label: .10 legit charger = normal; .30 impostor = attack; else other
        row['label']={'192.168.100.10':'normal','192.168.100.30':'attack'}.get(ip,'other')
        rows.append(row)
    return rows

def main():
    src=Path(sys.argv[1]); out=Path(sys.argv[2])
    allrows=[]
    for pc in sorted(src.glob('*.pcap*')):
        if pc.name.endswith('.sha256'): continue
        runlabel=pc.name.split('__')[0]
        allrows+=features_for_pcap(pc, runlabel)
    cols=list(allrows[0].keys())
    with open(out,'w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols); w.writeheader(); w.writerows(allrows)
    from collections import Counter
    print(f"wrote {len(allrows)} flows -> {out}")
    print("by label:", dict(Counter(r['label'] for r in allrows)))

if __name__=='__main__': main()
