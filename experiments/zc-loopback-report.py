import re,sys,statistics as st
rows={}
for l in open(sys.argv[1]):
    if not l.startswith("ROUND"): continue
    d=dict(re.findall(r'(\w+)=(\S+)',l))
    rows.setdefault((int(d['size']),int(l.split()[1])),{})[d['arm']]=d
for metric in ['worker_ns_per_kib','gbit_s','proc_ns_per_kib']:
  print("==",metric)
  for size in sorted({k[0] for k in rows}):
    rs=[rows[k] for k in sorted(rows) if k[0]==size]
    dc=[];dd=[];vals={'zc':[],'copy':[],'zc2':[]}
    for r in rs:
        v={a:float(r[a][metric]) for a in r}
        for a in v: vals[a].append(v[a])
        m=(v['zc']+v['zc2'])/2
        dc.append(100*(v['copy']-m)/m); dd.append(100*abs(v['zc']-v['zc2'])/m)
    print(f"size={size:6} n={len(rs)} med zc={st.median(vals['zc']):9.1f} zc2={st.median(vals['zc2']):9.1f} copy={st.median(vals['copy']):9.1f} | copy-vs-zc% med={st.median(dc):+.1f} range=[{min(dc):+.1f},{max(dc):+.1f}] | floor |zc-zc2|% med={st.median(dd):.1f} max={max(dd):.1f}")
