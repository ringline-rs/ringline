"""Zero-copy hold time and slots held at a check, over cachecannon's window,
from the server's counter line. holdtime.py analyze.tsv fetchdir"""
import sys, re, json, statistics as st
from datetime import datetime
def window(d):
    ts=[]
    for line in open(f"{d}/result.jsonl"):
        if '"sample"' in line and line.startswith("{"):
            o=json.loads(line)
            if o.get("type")=="sample":
                t=re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z","+00:00"))
                ts.append(int(datetime.fromisoformat(t).timestamp()*1000))
    return ts[0]-1000, ts[-1]
rows=[l.rstrip('\n').split('\t') for l in open(sys.argv[1]) if l.startswith('r') and len(l.split('\t'))>15 and len(l.split('\t')[1])==36]
agg={}
for r in rows:
    d=f"{sys.argv[2]}/{r[1]}"; t0,t1=window(d)
    recs=[{k:int(v) for k,v in (f.split("=",1) for f in line.split()[1:] if "=" in f)} for line in open(f"{d}/server.log",errors="replace") if line.startswith("submit_mid_pass ")]
    a=min(recs,key=lambda x:abs(x["ms"]-t0)); b=min(recs,key=lambda x:abs(x["ms"]-t1))
    D={k:b[k]-a[k] for k in a}
    vals={"notif_ms":D["zcpool_zc_notif_ns"]/max(D["zcpool_zc_released"],1)/1e6,
          "op_ms":D["zcpool_zc_op_ns"]/max(D["zcpool_zc_op_done"],1)/1e6,
          "zc_held_at_check":D["zcpool_zc_at_check"]/max(D["zcpool_checked"],1),
          "zc_runs_per_s":D["tls_send_zc"]/((b["ms"]-a["ms"])/1000)}
    cell=r[0].split('-')[1].replace('rl75','')
    for k,v in vals.items(): agg.setdefault((cell,k),[]).append(v)
for c in ['ring','ringb','awslc','ringP','awslcP','ringS','awslcS']:
    print(c, " ".join(f"{k}={st.median(agg[(c,k)]):.3g}[{min(agg[(c,k)]):.3g}-{max(agg[(c,k)]):.3g}]" for k in ("notif_ms","op_ms","zc_held_at_check","zc_runs_per_s")))
